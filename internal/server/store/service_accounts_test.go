package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

func seedServiceAccount(t *testing.T, env *storetest.Env, prefix string) (store.Tenant, store.User) {
	t.Helper()
	tenant := env.NewTenant(t, prefix)
	sa, err := env.DB.CreateServiceAccount(context.Background(), tenant.ID,
		prefix+"-bot@service.internal", "CI bot", "analyst")
	if err != nil {
		t.Fatalf("create service account: %v", err)
	}
	return tenant, sa
}

// mintToken is the plaintext-then-hash split every caller of
// CreateServiceAccountToken has to perform; tests do the same thing the API
// handler does.
func mintToken(t *testing.T, env *storetest.Env, tenantID, userID uuid.UUID, expiresAt time.Time) (plaintext string, saved store.ServiceAccountToken) {
	t.Helper()
	plaintext, hash, err := pki.NewServiceAccountToken()
	if err != nil {
		t.Fatal(err)
	}
	saved, err = env.DB.CreateServiceAccountToken(context.Background(), tenantID, userID, hash, "ci", expiresAt, nil)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	return plaintext, saved
}

func TestCreateServiceAccountIsExcludedFromListUsers(t *testing.T) {
	env := storetest.Start(t)
	tenant, sa := seedServiceAccount(t, env, "sa-listusers-"+uuid.NewString())
	ctx := context.Background()

	if _, err := env.DB.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "human@bank.example", Role: "analyst",
	}); err != nil {
		t.Fatal(err)
	}

	users, err := env.DB.ListUsers(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u.ID == sa.ID {
			t.Fatalf("service account %s appeared in ListUsers, which compliance probes "+
				"read to bound the human admin population", sa.ID)
		}
	}
	if len(users) != 1 {
		t.Fatalf("ListUsers returned %d users, want 1 (the human only)", len(users))
	}
}

func TestListServiceAccountsFindsWhatListUsersExcludes(t *testing.T) {
	env := storetest.Start(t)
	tenant, sa := seedServiceAccount(t, env, "sa-list-"+uuid.NewString())

	accounts, err := env.DB.ListServiceAccounts(context.Background(), tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(accounts) != 1 || accounts[0].ID != sa.ID {
		t.Fatalf("ListServiceAccounts = %+v, want [%s]", accounts, sa.ID)
	}
	if !accounts[0].IsServiceAccount {
		t.Error("returned account is not marked IsServiceAccount")
	}
}

func TestLookupServiceAccountTokenAcceptsAFreshToken(t *testing.T) {
	env := storetest.Start(t)
	tenant, sa := seedServiceAccount(t, env, "sa-fresh-"+uuid.NewString())
	now := time.Now()

	plaintext, _ := mintToken(t, env, tenant.ID, sa.ID, now.Add(24*time.Hour))

	p, err := env.DB.LookupServiceAccountToken(context.Background(), pki.HashToken(plaintext), now)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if p.TenantID != tenant.ID || p.UserID != sa.ID {
		t.Errorf("principal = %+v, want tenant %s user %s", p, tenant.ID, sa.ID)
	}
	if p.Role != "analyst" {
		t.Errorf("role = %q, want analyst", p.Role)
	}
}

func TestLookupServiceAccountTokenRejectsAnUnknownToken(t *testing.T) {
	env := storetest.Start(t)

	_, err := env.DB.LookupServiceAccountToken(context.Background(),
		pki.HashToken("dsdlp_sat_nonexistent"), time.Now())
	if !errors.Is(err, store.ErrServiceAccountTokenInvalid) {
		t.Fatalf("err = %v, want ErrServiceAccountTokenInvalid", err)
	}
}

func TestLookupServiceAccountTokenRejectsAnExpiredToken(t *testing.T) {
	env := storetest.Start(t)
	tenant, sa := seedServiceAccount(t, env, "sa-expired-"+uuid.NewString())
	now := time.Now()

	plaintext, _ := mintToken(t, env, tenant.ID, sa.ID, now.Add(time.Hour))

	_, err := env.DB.LookupServiceAccountToken(context.Background(),
		pki.HashToken(plaintext), now.Add(2*time.Hour))
	if !errors.Is(err, store.ErrServiceAccountTokenInvalid) {
		t.Fatalf("err = %v, want ErrServiceAccountTokenInvalid", err)
	}
}

func TestRevokeServiceAccountTokenStopsItWorking(t *testing.T) {
	env := storetest.Start(t)
	tenant, sa := seedServiceAccount(t, env, "sa-revoke-"+uuid.NewString())
	now := time.Now()

	plaintext, saved := mintToken(t, env, tenant.ID, sa.ID, now.Add(24*time.Hour))

	if _, err := env.DB.LookupServiceAccountToken(context.Background(), pki.HashToken(plaintext), now); err != nil {
		t.Fatalf("token did not work before revocation: %v", err)
	}

	if err := env.DB.RevokeServiceAccountToken(context.Background(), tenant.ID, saved.ID, now); err != nil {
		t.Fatalf("revoke: %v", err)
	}

	_, err := env.DB.LookupServiceAccountToken(context.Background(), pki.HashToken(plaintext), now)
	if !errors.Is(err, store.ErrServiceAccountTokenInvalid) {
		t.Fatalf("err after revocation = %v, want ErrServiceAccountTokenInvalid", err)
	}
}

// TestRevokingOneTokenLeavesItsSiblingsWorking: rotation means minting the
// replacement before revoking the one it replaces, and that only works if
// revoking one token does not disturb another the same service account
// holds.
func TestRevokingOneTokenLeavesItsSiblingsWorking(t *testing.T) {
	env := storetest.Start(t)
	tenant, sa := seedServiceAccount(t, env, "sa-siblings-"+uuid.NewString())
	now := time.Now()

	oldPlain, oldSaved := mintToken(t, env, tenant.ID, sa.ID, now.Add(24*time.Hour))
	newPlain, _ := mintToken(t, env, tenant.ID, sa.ID, now.Add(24*time.Hour))

	if err := env.DB.RevokeServiceAccountToken(context.Background(), tenant.ID, oldSaved.ID, now); err != nil {
		t.Fatalf("revoke old: %v", err)
	}

	if _, err := env.DB.LookupServiceAccountToken(context.Background(), pki.HashToken(oldPlain), now); !errors.Is(err, store.ErrServiceAccountTokenInvalid) {
		t.Errorf("revoked token still works: err = %v", err)
	}
	if _, err := env.DB.LookupServiceAccountToken(context.Background(), pki.HashToken(newPlain), now); err != nil {
		t.Errorf("sibling token stopped working: %v", err)
	}
}

// TestDisablingAServiceAccountStopsEveryTokenAtOnce: the account-level kill
// switch, for when nobody is sure how many tokens the identity has out in the
// wild.
func TestDisablingAServiceAccountStopsEveryTokenAtOnce(t *testing.T) {
	env := storetest.Start(t)
	tenant, sa := seedServiceAccount(t, env, "sa-disable-"+uuid.NewString())
	now := time.Now()

	first, _ := mintToken(t, env, tenant.ID, sa.ID, now.Add(24*time.Hour))
	second, _ := mintToken(t, env, tenant.ID, sa.ID, now.Add(24*time.Hour))

	if err := env.DB.DisableServiceAccount(context.Background(), tenant.ID, sa.ID); err != nil {
		t.Fatalf("disable: %v", err)
	}

	for _, plain := range []string{first, second} {
		if _, err := env.DB.LookupServiceAccountToken(context.Background(), pki.HashToken(plain), now); !errors.Is(err, store.ErrServiceAccountTokenInvalid) {
			t.Errorf("token %q still works after the account was disabled: err = %v", pki.RedactToken(plain, pki.ServiceAccountTokenPrefix), err)
		}
	}
}

// TestAServiceAccountTokenCannotAuthenticateAHumansRow: defence in depth. If
// LookupServiceAccountToken's is_service_account check were ever dropped, a
// token minted against a service account's hash could not be presented
// against a human's row anyway -- there is no code path that lets a caller
// choose which user_id a token resolves to except CreateServiceAccountToken's
// own argument, and this pins that this stays true.
func TestAServiceAccountTokenCannotAuthenticateAHumansRow(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "sa-human-"+uuid.NewString())
	human, err := env.DB.CreateUser(context.Background(), store.User{
		TenantID: tenant.ID, Email: "human@bank.example", Role: "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()

	plaintext, hash, err := pki.NewServiceAccountToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.DB.CreateServiceAccountToken(context.Background(), tenant.ID, human.ID, hash, "ci", now.Add(time.Hour), nil); err != nil {
		t.Fatalf("create token against a human row: %v", err)
	}

	_, err = env.DB.LookupServiceAccountToken(context.Background(), pki.HashToken(plaintext), now)
	if !errors.Is(err, store.ErrServiceAccountTokenInvalid) {
		t.Fatalf("a token minted against a human user's row resolved: err = %v, want ErrServiceAccountTokenInvalid", err)
	}
}

func TestDisableServiceAccountOnAlreadyDisabledReturnsNoRows(t *testing.T) {
	env := storetest.Start(t)
	tenant, sa := seedServiceAccount(t, env, "sa-double-disable-"+uuid.NewString())
	ctx := context.Background()

	if err := env.DB.DisableServiceAccount(ctx, tenant.ID, sa.ID); err != nil {
		t.Fatalf("first disable: %v", err)
	}
	// A second disable of an already-disabled account is a no-op that still
	// finds a row to not-match against, distinguishing it from an id that was
	// never a service account at all.
	err := env.DB.DisableServiceAccount(ctx, tenant.ID, sa.ID)
	if err == nil {
		t.Fatal("disabling an already-disabled account reported success")
	}
}

func TestDisableServiceAccountRefusesAnOrdinaryUser(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "sa-refuse-"+uuid.NewString())
	human, err := env.DB.CreateUser(ctx, store.User{
		TenantID: tenant.ID, Email: "human@bank.example", Role: "analyst",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := env.DB.DisableServiceAccount(ctx, tenant.ID, human.ID); err == nil {
		t.Fatal("DisableServiceAccount disabled a human user's account")
	}

	users, err := env.DB.ListUsers(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(users) != 1 || users[0].Disabled {
		t.Fatalf("the human user was disabled by a call meant only for service accounts: %+v", users)
	}
}

// TestTouchServiceAccountTokenRecordsLastUse is what lets an operator tell
// which integration is still using a credential before turning it off --
// the entire reason last_used_at exists on this table and not only on
// enrollment_tokens, which has no equivalent column.
func TestTouchServiceAccountTokenRecordsLastUse(t *testing.T) {
	env := storetest.Start(t)
	tenant, sa := seedServiceAccount(t, env, "sa-touch-"+uuid.NewString())
	now := time.Now()

	_, saved := mintToken(t, env, tenant.ID, sa.ID, now.Add(time.Hour))
	if saved.LastUsedAt != nil {
		t.Fatalf("a freshly minted token already has a last-used time: %v", saved.LastUsedAt)
	}

	touchedAt := now.Add(5 * time.Minute).Truncate(time.Microsecond)
	env.DB.TouchServiceAccountToken(context.Background(), tenant.ID, saved.ID, touchedAt)

	tokens, err := env.DB.ListServiceAccountTokens(context.Background(), tenant.ID, sa.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 1 || tokens[0].LastUsedAt == nil {
		t.Fatalf("last_used_at was not recorded: %+v", tokens)
	}
	if !tokens[0].LastUsedAt.Equal(touchedAt) {
		t.Errorf("last_used_at = %s, want %s", tokens[0].LastUsedAt, touchedAt)
	}
}

func TestListServiceAccountTokensOrdersNewestFirstAndOmitsOtherAccounts(t *testing.T) {
	env := storetest.Start(t)
	tenant, sa := seedServiceAccount(t, env, "sa-tokenlist-"+uuid.NewString())
	other, otherSA := seedServiceAccount(t, env, "sa-tokenlist-other-"+uuid.NewString())
	now := time.Now()

	_, first := mintToken(t, env, tenant.ID, sa.ID, now.Add(time.Hour))
	_, second := mintToken(t, env, tenant.ID, sa.ID, now.Add(time.Hour))
	mintToken(t, env, other.ID, otherSA.ID, now.Add(time.Hour))

	tokens, err := env.DB.ListServiceAccountTokens(context.Background(), tenant.ID, sa.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(tokens) != 2 {
		t.Fatalf("got %d tokens, want 2 (the other service account's token must not appear)", len(tokens))
	}
	if tokens[0].ID != second.ID || tokens[1].ID != first.ID {
		t.Errorf("tokens not newest-first: %+v", tokens)
	}
}
