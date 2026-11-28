package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func TestTenantAccountDefaultsToAnOpenEndedTrial(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "acct-default")
	ctx := context.Background()

	a, err := env.DB.TenantAccount(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if a.Plan != "trial" || a.TrialEndsAt != nil || a.SuspendedAt != nil ||
		a.PaymentFailedAt != nil || a.DunningStep != 0 || a.ReadOnlySince != nil {
		t.Errorf("new tenant account = %+v, want an untouched trial", a)
	}
	if a.Slug != tenant.Slug {
		t.Errorf("slug = %q, want %q", a.Slug, tenant.Slug)
	}

	bySlug, err := env.DB.TenantAccountBySlug(ctx, tenant.Slug)
	if err != nil {
		t.Fatal(err)
	}
	if bySlug.ID != tenant.ID {
		t.Errorf("by slug resolved %s, want %s", bySlug.ID, tenant.ID)
	}
	if _, err := env.DB.TenantAccountBySlug(ctx, "no-such-tenant-"+uuid.NewString()); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("unknown slug: err = %v, want ErrNoRows", err)
	}
}

func TestSetTenantPlanClearsTheTrialClockOnAPaidPlan(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "acct-plan")
	ctx := context.Background()
	ends := time.Now().Add(14 * 24 * time.Hour)

	if err := env.DB.SetTenantPlan(ctx, tenant.ID, "trial", &ends); err != nil {
		t.Fatal(err)
	}
	a, _ := env.DB.TenantAccount(ctx, tenant.ID)
	if a.TrialEndsAt == nil || !a.TrialEndsAt.Equal(ends.Truncate(time.Microsecond)) {
		t.Errorf("trial_ends_at = %v, want %v", a.TrialEndsAt, ends)
	}

	if err := env.DB.SetTenantPlan(ctx, tenant.ID, "team", &ends); err != nil {
		t.Fatal(err)
	}
	a, _ = env.DB.TenantAccount(ctx, tenant.ID)
	if a.Plan != "team" || a.TrialEndsAt != nil {
		t.Errorf("after choosing a plan: plan=%q trial_ends_at=%v, want team and nil", a.Plan, a.TrialEndsAt)
	}

	// Another tenant's id does not resolve under RLS.
	other := env.NewTenant(t, "acct-plan-other")
	if err := env.DB.InTenant(ctx, other.ID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `update tenants set plan = 'stolen' where id = $1`, tenant.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 0 {
			t.Error("tenant B updated tenant A's plan through RLS")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestSuspendAndUnsuspendTenant(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "acct-suspend")
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)

	if _, err := env.DB.SuspendTenant(ctx, tenant.Slug, "arbitrary", now); !errors.Is(err, store.ErrSuspendReason) {
		t.Errorf("free-text reason accepted: %v", err)
	}
	id, err := env.DB.SuspendTenant(ctx, tenant.Slug, "terms", now)
	if err != nil {
		t.Fatal(err)
	}
	if id != tenant.ID {
		t.Errorf("suspend returned %s, want %s", id, tenant.ID)
	}
	a, _ := env.DB.TenantAccount(ctx, tenant.ID)
	if a.SuspendedAt == nil || !a.SuspendedAt.Equal(now) || a.SuspendedReason != "terms" {
		t.Errorf("after suspend: %+v", a)
	}

	// Suspending again keeps the first timestamp.
	if _, err := env.DB.SuspendTenant(ctx, tenant.Slug, "legal_hold", now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	a, _ = env.DB.TenantAccount(ctx, tenant.ID)
	if !a.SuspendedAt.Equal(now) || a.SuspendedReason != "legal_hold" {
		t.Errorf("second suspend: at=%v reason=%q", a.SuspendedAt, a.SuspendedReason)
	}

	if _, err := env.DB.UnsuspendTenant(ctx, tenant.Slug); err != nil {
		t.Fatal(err)
	}
	a, _ = env.DB.TenantAccount(ctx, tenant.ID)
	if a.SuspendedAt != nil || a.SuspendedReason != "" || a.ReadOnlySince != nil {
		t.Errorf("after unsuspend: %+v", a)
	}

	if _, err := env.DB.SuspendTenant(ctx, "no-such-"+uuid.NewString(), "terms", now); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("unknown slug: err = %v, want ErrNoRows", err)
	}
}

func TestDunningSweepAdvancesStepsAndStops(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "acct-dunning")
	ctx := context.Background()
	day := 24 * time.Hour
	failed := time.Now().Truncate(time.Microsecond)

	if _, err := env.DB.MarkPaymentFailed(ctx, tenant.Slug, failed); err != nil {
		t.Fatal(err)
	}
	// A second failure does not restart the clock.
	if _, err := env.DB.MarkPaymentFailed(ctx, tenant.Slug, failed.Add(day)); err != nil {
		t.Fatal(err)
	}
	a, _ := env.DB.TenantAccount(ctx, tenant.ID)
	if a.PaymentFailedAt == nil || !a.PaymentFailedAt.Equal(failed) || a.DunningStep != 1 {
		t.Fatalf("after failure: at=%v step=%d", a.PaymentFailedAt, a.DunningStep)
	}

	for _, tc := range []struct {
		at                        time.Duration
		step                      int
		readOnly, suspended, adv  bool
		readOnlyCount, suspCount  int64
		expectAdvancedAtLeastOnce bool
	}{
		{2 * day, 1, false, false, false, 0, 0, false},
		{3 * day, 2, false, false, true, 0, 0, true},
		{7 * day, 3, false, false, true, 0, 0, true},
		{14 * day, 4, true, false, true, 1, 0, true},
		{20 * day, 4, true, false, false, 0, 0, false},
		{30 * day, 5, true, true, true, 0, 1, true},
		{45 * day, 5, true, true, false, 0, 0, false},
	} {
		res, err := env.DB.AdvanceAccountStates(ctx, failed.Add(tc.at))
		if err != nil {
			t.Fatalf("sweep at +%s: %v", tc.at, err)
		}
		a, _ := env.DB.TenantAccount(ctx, tenant.ID)
		if a.DunningStep != tc.step {
			t.Errorf("at +%s: step = %d, want %d", tc.at, a.DunningStep, tc.step)
		}
		if (a.ReadOnlySince != nil) != tc.readOnly {
			t.Errorf("at +%s: read_only_since = %v, want set=%v", tc.at, a.ReadOnlySince, tc.readOnly)
		}
		if (a.SuspendedAt != nil) != tc.suspended {
			t.Errorf("at +%s: suspended_at = %v, want set=%v", tc.at, a.SuspendedAt, tc.suspended)
		}
		if tc.suspended && a.SuspendedReason != "non_payment" {
			t.Errorf("at +%s: reason = %q, want non_payment", tc.at, a.SuspendedReason)
		}
		// Other tenants in the shared database may move too, so only this
		// tenant's own transitions are asserted on exactly; the counters are
		// checked for being at least what this tenant contributed.
		if res.ReadOnly < tc.readOnlyCount || res.Suspended < tc.suspCount {
			t.Errorf("at +%s: result = %+v, want at least read_only=%d suspended=%d",
				tc.at, res, tc.readOnlyCount, tc.suspCount)
		}
	}

	// A successful charge resets everything, including the non-payment
	// suspension -- and only that one.
	if _, err := env.DB.MarkPaymentRecovered(ctx, tenant.Slug); err != nil {
		t.Fatal(err)
	}
	a, _ = env.DB.TenantAccount(ctx, tenant.ID)
	if a.PaymentFailedAt != nil || a.DunningStep != 0 || a.ReadOnlySince != nil || a.SuspendedAt != nil {
		t.Errorf("after recovery: %+v", a)
	}

	held := env.NewTenant(t, "acct-held")
	if _, err := env.DB.SuspendTenant(ctx, held.Slug, "legal_hold", failed); err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.MarkPaymentRecovered(ctx, held.Slug); err != nil {
		t.Fatal(err)
	}
	if a, _ := env.DB.TenantAccount(ctx, held.ID); a.SuspendedAt == nil || a.SuspendedReason != "legal_hold" {
		t.Errorf("a card working lifted a legal hold: %+v", a)
	}
}

func TestSweepMarksAnEndedTrialReadOnly(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "acct-trial")
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)
	ends := now.Add(-time.Minute)

	if err := env.DB.SetTenantPlan(ctx, tenant.ID, "trial", &ends); err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.AdvanceAccountStates(ctx, now); err != nil {
		t.Fatal(err)
	}
	a, _ := env.DB.TenantAccount(ctx, tenant.ID)
	if a.ReadOnlySince == nil || !a.ReadOnlySince.Equal(now) {
		t.Errorf("read_only_since = %v, want %v", a.ReadOnlySince, now)
	}
	if a.SuspendedAt != nil {
		t.Error("an ended trial was suspended; it is read-only, not closed")
	}

	// Choosing a plan is what lifts it; the sweep leaves the mark alone and
	// the state function ignores it once the plan is paid.
	if _, err := env.DB.AdvanceAccountStates(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	a, _ = env.DB.TenantAccount(ctx, tenant.ID)
	if !a.ReadOnlySince.Equal(now) {
		t.Errorf("second sweep moved read_only_since to %v", a.ReadOnlySince)
	}
}

func TestSweepMarksACancelledSubscriptionReadOnly(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "acct-cancelled")
	ctx := context.Background()
	now := time.Now().Truncate(time.Microsecond)

	// What the billing sweep leaves behind at the end of a cancelled period.
	if err := env.DB.SetTenantPlan(ctx, tenant.ID, "cancelled", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.AdvanceAccountStates(ctx, now); err != nil {
		t.Fatal(err)
	}
	a, _ := env.DB.TenantAccount(ctx, tenant.ID)
	if a.ReadOnlySince == nil || !a.ReadOnlySince.Equal(now) {
		t.Errorf("read_only_since = %v, want %v", a.ReadOnlySince, now)
	}
	if a.SuspendedAt != nil {
		t.Error("a cancelled subscription was suspended; it is read-only, not closed")
	}

	// Idempotent: the mark is the first observation, not the latest sweep.
	if _, err := env.DB.AdvanceAccountStates(ctx, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	a, _ = env.DB.TenantAccount(ctx, tenant.ID)
	if !a.ReadOnlySince.Equal(now) {
		t.Errorf("second sweep moved read_only_since to %v", a.ReadOnlySince)
	}

	// A successful charge does not lift it: there is no subscription for
	// the charge to be against until a plan is chosen.
	if _, err := env.DB.MarkPaymentRecovered(ctx, tenant.Slug); err != nil {
		t.Fatal(err)
	}
	a, _ = env.DB.TenantAccount(ctx, tenant.ID)
	if a.ReadOnlySince == nil {
		t.Error("payment recovery cleared the read-only mark of a cancelled subscription")
	}
}

func TestSignInRecoveryCodeHash(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "acct-recovery")
	ctx := context.Background()

	if _, _, err := env.DB.SignInRecoveryCodeHash(ctx, tenant.Slug); !errors.Is(err, store.ErrNoRecoveryCode) {
		t.Errorf("read with no code: err = %v, want ErrNoRecoveryCode", err)
	}
	if st, err := env.DB.SignInRecoveryCodeStatus(ctx, tenant.ID); err != nil || st.Set {
		t.Errorf("status with no code: %+v %v", st, err)
	}

	// The code is the workspace's: no OIDC configuration is needed, so a
	// SAML-only workspace (or one on email codes) can hold one.
	owner := store.NewID()
	if err := env.DB.SetSignInRecoveryCode(ctx, tenant.ID, owner, []byte("hash")); err != nil {
		t.Fatalf("set with no OIDC: %v", err)
	}
	id, hash, err := env.DB.SignInRecoveryCodeHash(ctx, tenant.Slug)
	if err != nil {
		t.Fatal(err)
	}
	if id != tenant.ID || string(hash) != "hash" {
		t.Errorf("got %s %q", id, hash)
	}
	st, err := env.DB.SignInRecoveryCodeStatus(ctx, tenant.ID)
	if err != nil || !st.Set || st.CreatedAt == nil || st.CreatedBy == nil || *st.CreatedBy != owner {
		t.Errorf("status = %+v, %v", st, err)
	}

	// Saving an SSO configuration does not touch the code: the handler
	// decides when to mint a new one.
	if err := env.DB.PutOIDCConfig(ctx, store.OIDCConfig{
		TenantID: tenant.ID, Issuer: "https://idp.example", ClientID: "c2", ClientSecret: []byte("sealed"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, hash, err := env.DB.SignInRecoveryCodeHash(ctx, tenant.Slug); err != nil || string(hash) != "hash" {
		t.Errorf("after an OIDC save: hash=%q err=%v", hash, err)
	}
}

// A code written only to the old tenant_oidc column -- by a replica on the
// previous release during an upgrade -- still signs an owner in, and is
// spent like any other.
func TestALegacyOIDCRecoveryCodeStillWorks(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "acct-legacy-recovery")
	ctx := context.Background()
	owner, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "owner@legacy.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.PutOIDCConfig(ctx, store.OIDCConfig{
		TenantID: tenant.ID, Issuer: "https://idp.example", ClientID: "c", ClientSecret: []byte("sealed"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := env.AdminConn(t).Exec(ctx,
		`update tenant_oidc set recovery_code_hash = 'legacy' where tenant_id = $1`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	if _, hash, err := env.DB.SignInRecoveryCodeHash(ctx, tenant.Slug); err != nil || string(hash) != "legacy" {
		t.Fatalf("legacy code: hash=%q err=%v", hash, err)
	}
	if st, err := env.DB.SignInRecoveryCodeStatus(ctx, tenant.ID); err != nil || !st.Set {
		t.Errorf("status = %+v, %v; want set", st, err)
	}
	if _, _, err := env.DB.RedeemRecoveryCode(ctx, tenant.ID, owner.ID, []byte("legacy"), "ua", "127.0.0.1", time.Now()); err != nil {
		t.Fatalf("redeem legacy: %v", err)
	}
	if _, _, err := env.DB.SignInRecoveryCodeHash(ctx, tenant.Slug); !errors.Is(err, store.ErrNoRecoveryCode) {
		t.Errorf("after redeeming the legacy code: err = %v, want ErrNoRecoveryCode", err)
	}

	// Minting a new code clears any legacy one, so it cannot come back.
	if _, err := env.AdminConn(t).Exec(ctx,
		`update tenant_oidc set recovery_code_hash = 'stale' where tenant_id = $1`, tenant.ID); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.SetSignInRecoveryCode(ctx, tenant.ID, uuid.Nil, []byte("fresh")); err != nil {
		t.Fatal(err)
	}
	var legacy []byte
	if err := env.AdminConn(t).QueryRow(ctx,
		`select recovery_code_hash from tenant_oidc where tenant_id = $1`, tenant.ID).Scan(&legacy); err != nil {
		t.Fatal(err)
	}
	if legacy != nil {
		t.Errorf("legacy column = %q after a new code, want null", legacy)
	}
}

// Redeeming a code issues the break-glass session and nulls the hash in one
// transaction, so the second redeem has nothing to match and no session is
// written for it.
func TestRedeemRecoveryCodeSpendsIt(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "acct-redeem")
	ctx := context.Background()
	owner, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "owner@redeem.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.DB.SetSignInRecoveryCode(ctx, tenant.ID, owner.ID, []byte("hash")); err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	// The wrong hash spends nothing and issues nothing.
	if _, _, err := env.DB.RedeemRecoveryCode(ctx, tenant.ID, owner.ID, []byte("other"), "ua", "127.0.0.1", now); !errors.Is(err, store.ErrRecoveryCodeSpent) {
		t.Fatalf("wrong hash: err = %v, want ErrRecoveryCodeSpent", err)
	}
	if _, hash, err := env.DB.SignInRecoveryCodeHash(ctx, tenant.Slug); err != nil || string(hash) != "hash" {
		t.Errorf("a refused redeem touched the hash: %q %v", hash, err)
	}

	sess, token, err := env.DB.RedeemRecoveryCode(ctx, tenant.ID, owner.ID, []byte("hash"), "ua", "127.0.0.1", now)
	if err != nil {
		t.Fatal(err)
	}
	if got := sess.ExpiresAt.Sub(now); got != store.BreakGlassSessionLifetime {
		t.Errorf("lifetime = %s, want %s", got, store.BreakGlassSessionLifetime)
	}
	if p, err := env.DB.LookupSession(ctx, token, now.Add(time.Minute)); err != nil || !p.BreakGlass {
		t.Errorf("redeemed session: break_glass=%v err=%v", p.BreakGlass, err)
	}
	if _, _, err := env.DB.SignInRecoveryCodeHash(ctx, tenant.Slug); !errors.Is(err, store.ErrNoRecoveryCode) {
		t.Errorf("after redeeming: err = %v, want ErrNoRecoveryCode (the hash is gone)", err)
	}

	// Spent: the same hash again is refused.
	if _, _, err := env.DB.RedeemRecoveryCode(ctx, tenant.ID, owner.ID, []byte("hash"), "ua", "127.0.0.1", now); !errors.Is(err, store.ErrRecoveryCodeSpent) {
		t.Errorf("second redeem: err = %v, want ErrRecoveryCodeSpent", err)
	}
	sessions, err := env.DB.ListSessions(ctx, tenant.ID, owner.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 1 {
		t.Errorf("owner has %d sessions, want the one the first redeem issued", len(sessions))
	}

	// A new code can be minted after; the old hash does not come back.
	if err := env.DB.SetSignInRecoveryCode(ctx, tenant.ID, owner.ID, []byte("hash2")); err != nil {
		t.Fatal(err)
	}
	if _, hash, err := env.DB.SignInRecoveryCodeHash(ctx, tenant.Slug); err != nil || string(hash) != "hash2" {
		t.Errorf("after re-mint: hash=%q err=%v", hash, err)
	}
}

func TestBreakGlassSessionIsShortAndMarked(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "acct-bg")
	ctx := context.Background()
	owner, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "owner@bg.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	sess, token, err := env.DB.CreateBreakGlassSession(ctx, tenant.ID, owner.ID, "ua", "127.0.0.1", now)
	if err != nil {
		t.Fatal(err)
	}
	if got := sess.ExpiresAt.Sub(now); got != store.BreakGlassSessionLifetime {
		t.Errorf("lifetime = %s, want %s", got, store.BreakGlassSessionLifetime)
	}

	p, err := env.DB.LookupSession(ctx, token, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if !p.BreakGlass {
		t.Error("break-glass session resolved without the mark")
	}
	if _, err := env.DB.LookupSession(ctx, token, now.Add(61*time.Minute)); !errors.Is(err, store.ErrSessionInvalid) {
		t.Errorf("after 61 minutes: err = %v, want ErrSessionInvalid", err)
	}

	_, ordinary, err := env.DB.CreateSession(ctx, tenant.ID, owner.ID, "ua", "127.0.0.1", now)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := env.DB.LookupSession(ctx, ordinary, now); err != nil || p.BreakGlass {
		t.Errorf("ordinary session: break_glass=%v err=%v", p.BreakGlass, err)
	}
}

func TestOTPFallbackWindow(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "acct-fallback")
	ctx := context.Background()
	until := time.Now().Add(7 * 24 * time.Hour).Truncate(time.Microsecond)

	if err := env.DB.SetOTPFallback(ctx, tenant.ID, &until); err != nil {
		t.Fatal(err)
	}
	if a, _ := env.DB.TenantAccountBySlug(ctx, tenant.Slug); a.OTPFallbackUntil == nil || !a.OTPFallbackUntil.Equal(until) {
		t.Errorf("otp_fallback_until = %v, want %v", a.OTPFallbackUntil, until)
	}
	if err := env.DB.SetOTPFallback(ctx, tenant.ID, nil); err != nil {
		t.Fatal(err)
	}
	if a, _ := env.DB.TenantAccountBySlug(ctx, tenant.Slug); a.OTPFallbackUntil != nil {
		t.Errorf("otp_fallback_until = %v after clearing", a.OTPFallbackUntil)
	}
	if err := env.DB.SetOTPFallback(ctx, uuid.New(), &until); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("unknown tenant: err = %v, want ErrNoRows", err)
	}
}

// A sign-in save writes the configuration and rotates the owner recovery code
// together or not at all. A failure after the configuration row (here the
// recovery write: a nil hash breaks its NOT NULL) must leave no new IdP live
// beside a code nobody was shown.
func TestASignInSaveAndItsRecoveryCodeCommitTogether(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "atomic")
	owner := newUser(t, tenant, "owner@atomic.example")
	cfg := store.OIDCConfig{
		TenantID: tenant.ID, Issuer: "https://idp.atomic.example", ClientID: "client",
		ClientSecret: []byte("sealed"),
	}

	if err := testDB.PutOIDCConfigWithRecoveryCode(ctx, cfg, owner, nil); err == nil {
		t.Fatal("a save whose recovery write fails returned no error")
	}
	if _, err := testDB.OIDCConfigByTenant(ctx, tenant.ID); !errors.Is(err, store.ErrNoOIDCConfig) {
		t.Fatalf("the configuration survived a failed recovery write: %v", err)
	}

	if err := testDB.PutOIDCConfigWithRecoveryCode(ctx, cfg, owner, []byte("hash-1")); err != nil {
		t.Fatalf("save: %v", err)
	}
	if got, err := testDB.OIDCConfigByTenant(ctx, tenant.ID); err != nil || got.Issuer != cfg.Issuer {
		t.Fatalf("config = %+v (%v)", got, err)
	}
	if _, hash, err := testDB.SignInRecoveryCodeHash(ctx, tenant.Slug); err != nil || string(hash) != "hash-1" {
		t.Fatalf("recovery hash = %q (%v), want the one saved with the config", hash, err)
	}

	// A second failed save keeps BOTH the previous configuration and the
	// previous code.
	next := cfg
	next.Issuer = "https://evil.atomic.example"
	if err := testDB.PutOIDCConfigWithRecoveryCode(ctx, next, owner, nil); err == nil {
		t.Fatal("second failing save returned no error")
	}
	if got, _ := testDB.OIDCConfigByTenant(ctx, tenant.ID); got.Issuer != cfg.Issuer {
		t.Errorf("issuer = %q after a failed save, want the previous one", got.Issuer)
	}
	if _, hash, _ := testDB.SignInRecoveryCodeHash(ctx, tenant.Slug); string(hash) != "hash-1" {
		t.Errorf("recovery hash = %q after a failed save, want the previous one", hash)
	}
}
