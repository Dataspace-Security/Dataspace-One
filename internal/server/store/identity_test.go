package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

func identityFixture(t *testing.T) (*storetest.Env, store.Tenant, store.User) {
	t.Helper()
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "identity-"+uuid.NewString()[:8])
	user, err := env.DB.CreateUser(context.Background(), store.User{
		TenantID: tenant.ID, Email: "owner@identity.example", Role: "owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	return env, tenant, user
}

func TestIdentitySettingsDefaultAndRoundTrip(t *testing.T) {
	env, tenant, user := identityFixture(t)
	ctx := context.Background()

	got, err := env.DB.IdentitySettingsFor(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.MFARequired != store.MFAPolicyOff || !got.AcceptIdPMFA ||
		got.IdleTimeoutMinutes != store.DefaultIdleTimeoutMinutes || len(got.IPAllowlist) != 0 {
		t.Errorf("defaults = %+v", got)
	}

	want := store.IdentitySettings{MFARequired: store.MFAPolicyAdmins, AcceptIdPMFA: false,
		IdleTimeoutMinutes: 15, IPAllowlist: []string{"10.0.0.0/8"}}
	if err := env.DB.PutIdentitySettings(ctx, tenant.ID, user.ID, want); err != nil {
		t.Fatal(err)
	}
	got, err = env.DB.IdentitySettingsFor(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.MFARequired != want.MFARequired || got.AcceptIdPMFA || got.IdleTimeoutMinutes != 15 ||
		len(got.IPAllowlist) != 1 || got.UpdatedBy == nil || *got.UpdatedBy != user.ID {
		t.Errorf("saved = %+v", got)
	}

	// The table's own limits hold even if a caller skipped validation.
	bad := want
	bad.IdleTimeoutMinutes = 1
	if err := env.DB.PutIdentitySettings(ctx, tenant.ID, user.ID, bad); err == nil {
		t.Error("a one-minute idle timeout was stored")
	}

	// The platform's break-glass empties the list and only the list.
	id, err := env.DB.ClearIPAllowlist(ctx, tenant.Slug)
	if err != nil || id != tenant.ID {
		t.Fatalf("clear: %v %v", id, err)
	}
	got, _ = env.DB.IdentitySettingsFor(ctx, tenant.ID)
	if len(got.IPAllowlist) != 0 || got.MFARequired != store.MFAPolicyAdmins {
		t.Errorf("after clear = %+v", got)
	}
}

func TestMFARequiredFor(t *testing.T) {
	for _, c := range []struct {
		policy, role string
		want         bool
	}{
		{"off", "owner", false}, {"admins", "owner", true}, {"admins", "admin", true},
		{"admins", "analyst", false}, {"all", "auditor", true}, {"", "owner", false},
	} {
		if got := store.MFARequiredFor(c.policy, c.role); got != c.want {
			t.Errorf("MFARequiredFor(%q, %q) = %v", c.policy, c.role, got)
		}
	}
}

func TestTOTPStepIsSpentOnceAndConfirmsTheEnrolment(t *testing.T) {
	env, tenant, user := identityFixture(t)
	ctx := context.Background()
	now := time.Now()

	if _, err := env.DB.TOTPFor(ctx, tenant.ID, user.ID); !errors.Is(err, store.ErrNoTOTP) {
		t.Fatalf("before enrolment: %v", err)
	}
	if err := env.DB.PutPendingTOTP(ctx, tenant.ID, user.ID, []byte("sealed-1")); err != nil {
		t.Fatal(err)
	}
	// Restarting a pending enrolment replaces it.
	if err := env.DB.PutPendingTOTP(ctx, tenant.ID, user.ID, []byte("sealed-2")); err != nil {
		t.Fatal(err)
	}
	if f, _ := env.DB.FactorsFor(ctx, tenant.ID, user.ID); f.Any() {
		t.Error("an unconfirmed authenticator counts as a factor")
	}

	if err := env.DB.UseTOTPStep(ctx, tenant.ID, user.ID, 100, now); err != nil {
		t.Fatal(err)
	}
	e, err := env.DB.TOTPFor(ctx, tenant.ID, user.ID)
	if err != nil || e.ConfirmedAt == nil || string(e.Secret) != "sealed-2" {
		t.Fatalf("after first code: %+v %v", e, err)
	}
	// The same step, and an earlier one, are refused: a code works once.
	for _, step := range []int64{100, 99} {
		if err := env.DB.UseTOTPStep(ctx, tenant.ID, user.ID, step, now); !errors.Is(err, store.ErrTOTPStepUsed) {
			t.Errorf("step %d replayed: %v", step, err)
		}
	}
	if err := env.DB.UseTOTPStep(ctx, tenant.ID, user.ID, 101, now); err != nil {
		t.Errorf("the next step: %v", err)
	}
	// A confirmed authenticator is not silently replaced.
	if err := env.DB.PutPendingTOTP(ctx, tenant.ID, user.ID, []byte("attacker")); !errors.Is(err, store.ErrTOTPConfirmed) {
		t.Errorf("overwrite confirmed: %v", err)
	}
	if f, _ := env.DB.FactorsFor(ctx, tenant.ID, user.ID); !f.TOTP {
		t.Error("a confirmed authenticator is not a factor")
	}
}

func TestCeremonyIsTakenOnceAndBoundToItsSession(t *testing.T) {
	env, tenant, user := identityFixture(t)
	ctx := context.Background()
	now := time.Now()
	sess, _, err := env.DB.CreateSession(ctx, tenant.ID, user.ID, "ua", "127.0.0.1", now)
	if err != nil {
		t.Fatal(err)
	}

	put := func(id string, sessionID uuid.UUID, expires time.Time) {
		t.Helper()
		if err := env.DB.PutCeremony(ctx, tenant.ID, store.Ceremony{
			ID: id, Kind: store.CeremonyPasskeyRegister, UserID: user.ID, SessionID: sessionID,
			Data: []byte("x"), ExpiresAt: expires,
		}); err != nil {
			t.Fatal(err)
		}
	}
	put("c1", sess.ID, now.Add(time.Minute))
	if _, err := env.DB.TakeCeremony(ctx, tenant.ID, "c1", store.CeremonyPasskeyRegister, uuid.New(), now); !errors.Is(err, store.ErrCeremonyInvalid) {
		t.Errorf("another session took it: %v", err)
	}
	if _, err := env.DB.TakeCeremony(ctx, tenant.ID, "c1", store.CeremonyPasskeyVerify, sess.ID, now); !errors.Is(err, store.ErrCeremonyInvalid) {
		t.Errorf("another kind took it: %v", err)
	}
	c, err := env.DB.TakeCeremony(ctx, tenant.ID, "c1", store.CeremonyPasskeyRegister, sess.ID, now)
	if err != nil || c.UserID != user.ID || string(c.Data) != "x" {
		t.Fatalf("take: %+v %v", c, err)
	}
	if _, err := env.DB.TakeCeremony(ctx, tenant.ID, "c1", store.CeremonyPasskeyRegister, sess.ID, now); !errors.Is(err, store.ErrCeremonyInvalid) {
		t.Errorf("taken twice: %v", err)
	}

	put("c2", sess.ID, now.Add(-time.Second))
	if _, err := env.DB.TakeCeremony(ctx, tenant.ID, "c2", store.CeremonyPasskeyRegister, sess.ID, now); !errors.Is(err, store.ErrCeremonyInvalid) {
		t.Errorf("expired ceremony taken: %v", err)
	}
}

func TestSAMLAssertionIsConsumedOnce(t *testing.T) {
	env, tenant, _ := identityFixture(t)
	other := env.NewTenant(t, "identity-other-"+uuid.NewString()[:8])
	ctx := context.Background()
	exp := time.Now().Add(5 * time.Minute)

	if err := env.DB.ConsumeSAMLAssertion(ctx, tenant.ID, "id-1", exp); err != nil {
		t.Fatal(err)
	}
	if err := env.DB.ConsumeSAMLAssertion(ctx, tenant.ID, "id-1", exp); !errors.Is(err, store.ErrAssertionReplayed) {
		t.Errorf("replay: %v", err)
	}
	// The record is per workspace.
	if err := env.DB.ConsumeSAMLAssertion(ctx, other.ID, "id-1", exp); err != nil {
		t.Errorf("another workspace: %v", err)
	}
}

func TestPasskeyCredentialIDIsUniqueInAWorkspace(t *testing.T) {
	env, tenant, user := identityFixture(t)
	ctx := context.Background()
	k := store.Passkey{UserID: user.ID, CredentialID: []byte{1, 2, 3}, Credential: []byte(`{}`), Name: "key"}
	added, err := env.DB.AddPasskey(ctx, tenant.ID, k)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.AddPasskey(ctx, tenant.ID, k); !errors.Is(err, store.ErrPasskeyRegistered) {
		t.Errorf("duplicate: %v", err)
	}
	found, err := env.DB.PasskeyByCredentialID(ctx, tenant.ID, []byte{1, 2, 3})
	if err != nil || found.ID != added.ID {
		t.Fatalf("lookup: %v %v", found.ID, err)
	}
	if _, err := env.DB.DeletePasskey(ctx, tenant.ID, uuid.New(), added.ID); !errors.Is(err, store.ErrPasskeyNotFound) {
		t.Errorf("someone else deleted it: %v", err)
	}
	if _, err := env.DB.DeletePasskey(ctx, tenant.ID, user.ID, added.ID); err != nil {
		t.Errorf("owner delete: %v", err)
	}
}

func TestLookupSessionEnforcesTheIdleTimeout(t *testing.T) {
	env, tenant, user := identityFixture(t)
	ctx := context.Background()
	now := time.Now()
	_, token, err := env.DB.CreateSession(ctx, tenant.ID, user.ID, "ua", "127.0.0.1", now)
	if err != nil {
		t.Fatal(err)
	}

	// The default is a day: a session idle for 23 hours is still good.
	p, err := env.DB.LookupSession(ctx, token, now.Add(23*time.Hour))
	if err != nil {
		t.Fatalf("idle 23 hours under the default day: %v", err)
	}
	if p.IdleTimeout != 24*time.Hour || p.MFAPolicy != store.MFAPolicyOff || p.HasFactor || p.MFAAt != nil {
		t.Errorf("principal = %+v", p)
	}

	// A workspace that asks for half an hour gets it.
	if err := env.DB.PutIdentitySettings(ctx, tenant.ID, user.ID, store.IdentitySettings{
		MFARequired: store.MFAPolicyOff, AcceptIdPMFA: true, IdleTimeoutMinutes: 30,
	}); err != nil {
		t.Fatal(err)
	}
	p, err = env.DB.LookupSession(ctx, token, now.Add(29*time.Minute))
	if err != nil {
		t.Fatalf("within 30 minutes: %v", err)
	}
	if p.IdleTimeout != 30*time.Minute {
		t.Errorf("idle timeout = %s, want 30m", p.IdleTimeout)
	}
	if _, err := env.DB.LookupSession(ctx, token, now.Add(31*time.Minute)); !errors.Is(err, store.ErrSessionInvalid) {
		t.Errorf("idle 31 minutes: %v, want ErrSessionInvalid", err)
	}

	// A request by a person slides it; a background one does not.
	env.DB.TouchSessionSeen(ctx, tenant.ID, p.SessionID, now.Add(25*time.Minute))
	if _, err := env.DB.LookupSession(ctx, token, now.Add(31*time.Minute)); !errors.Is(err, store.ErrSessionInvalid) {
		t.Errorf("a background touch slid the idle timeout: %v", err)
	}
	env.DB.TouchSession(ctx, tenant.ID, p.SessionID, now.Add(25*time.Minute))
	if _, err := env.DB.LookupSession(ctx, token, now.Add(31*time.Minute)); err != nil {
		t.Errorf("a touch did not slide the idle timeout: %v", err)
	}

	// The workspace's own setting.
	if err := env.DB.PutIdentitySettings(ctx, tenant.ID, user.ID, store.IdentitySettings{
		MFARequired: store.MFAPolicyAll, AcceptIdPMFA: true, IdleTimeoutMinutes: 5, IPAllowlist: []string{"10.0.0.0/8"},
	}); err != nil {
		t.Fatal(err)
	}
	p, err = env.DB.LookupSession(ctx, token, now.Add(29*time.Minute))
	if err != nil {
		t.Fatalf("within five minutes of the last touch: %v", err)
	}
	if p.IdleTimeout != 5*time.Minute || p.MFAPolicy != store.MFAPolicyAll || len(p.IPAllowlist) != 1 {
		t.Errorf("settings not read with the session: %+v", p)
	}
	if _, err := env.DB.LookupSession(ctx, token, now.Add(31*time.Minute)); !errors.Is(err, store.ErrSessionInvalid) {
		t.Errorf("idle six minutes with a five-minute timeout: %v", err)
	}
}

func TestSessionMFAAndFactors(t *testing.T) {
	env, tenant, user := identityFixture(t)
	ctx := context.Background()
	now := time.Now()

	sess, token, err := env.DB.CreateSessionWith(ctx, tenant.ID, user.ID, "ua", "127.0.0.1", now,
		store.SessionOptions{AuthMethod: store.AuthMethodOIDC, MFAMethod: store.MFAMethodIdP})
	if err != nil {
		t.Fatal(err)
	}
	if sess.MFAAt == nil || sess.MFAMethod != store.MFAMethodIdP {
		t.Errorf("session = %+v", sess)
	}
	p, err := env.DB.LookupSession(ctx, token, now)
	if err != nil || p.AuthMethod != store.AuthMethodOIDC || p.MFAMethod != store.MFAMethodIdP || p.MFAAt == nil {
		t.Fatalf("lookup = %+v %v", p, err)
	}

	later := now.Add(time.Minute)
	if err := env.DB.MarkSessionMFA(ctx, tenant.ID, sess.ID, store.MFAMethodTOTP, later); err != nil {
		t.Fatal(err)
	}
	p, _ = env.DB.LookupSession(ctx, token, later)
	if p.MFAMethod != store.MFAMethodTOTP || !p.MFAAt.Equal(later.Truncate(time.Microsecond)) && p.MFAAt.Sub(later).Abs() > time.Millisecond {
		t.Errorf("after mark = %v %v", p.MFAMethod, p.MFAAt)
	}

	if _, err := env.DB.AddPasskey(ctx, tenant.ID, store.Passkey{UserID: user.ID, CredentialID: []byte{9}, Credential: []byte(`{}`)}); err != nil {
		t.Fatal(err)
	}
	p, _ = env.DB.LookupSession(ctx, token, later)
	if !p.HasFactor {
		t.Error("a registered passkey is not seen as a factor")
	}

	// Resetting removes every factor and ends the sessions.
	ended, err := env.DB.ResetUserMFA(ctx, tenant.ID, user.ID, later)
	if err != nil || ended != 1 {
		t.Fatalf("reset: %d %v", ended, err)
	}
	if f, _ := env.DB.FactorsFor(ctx, tenant.ID, user.ID); f.Any() {
		t.Error("factors survived a reset")
	}
	if _, err := env.DB.LookupSession(ctx, token, later); !errors.Is(err, store.ErrSessionInvalid) {
		t.Error("the session survived a reset")
	}
}

func TestRevokeTenantSessionKeepsTheOwnerRule(t *testing.T) {
	env, tenant, owner := identityFixture(t)
	ctx := context.Background()
	now := time.Now()
	analyst, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "a@identity.example", Role: "analyst"})
	if err != nil {
		t.Fatal(err)
	}
	ownerSess, _, _ := env.DB.CreateSession(ctx, tenant.ID, owner.ID, "ua", "1.1.1.1", now)
	analystSess, _, _ := env.DB.CreateSession(ctx, tenant.ID, analyst.ID, "ua", "1.1.1.2", now)

	all, err := env.DB.ListTenantSessions(ctx, tenant.ID, now)
	if err != nil || len(all) != 2 {
		t.Fatalf("list = %d %v", len(all), err)
	}
	for _, s := range all {
		if s.Email == "" {
			t.Error("a session is listed without its user")
		}
	}

	if _, _, err := env.DB.RevokeTenantSession(ctx, tenant.ID, ownerSess.ID, false, now); !errors.Is(err, store.ErrOwnerSession) {
		t.Errorf("an admin ended an owner's session: %v", err)
	}
	if uid, email, err := env.DB.RevokeTenantSession(ctx, tenant.ID, analystSess.ID, false, now); err != nil || uid != analyst.ID || email != analyst.Email {
		t.Errorf("admin revoke: %v %v %v", uid, email, err)
	}
	if _, _, err := env.DB.RevokeTenantSession(ctx, tenant.ID, analystSess.ID, true, now); !errors.Is(err, store.ErrSessionInvalid) {
		t.Errorf("revoked twice: %v", err)
	}
	if _, _, err := env.DB.RevokeTenantSession(ctx, tenant.ID, ownerSess.ID, true, now); err != nil {
		t.Errorf("owner revoke: %v", err)
	}
}
