package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func TestAPIKeyScopesTravelWithTheLookup(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "api-keys-scopes")

	account, err := testDB.EnsureAPIKeyAccount(ctx, tenant.ID, "splunk-pull", "splunk-pull@api-keys.invalid", "analyst")
	if err != nil {
		t.Fatalf("ensure account: %v", err)
	}
	plaintext, hash, err := pki.NewServiceAccountToken()
	if err != nil {
		t.Fatal(err)
	}
	expires := time.Now().Add(time.Hour)
	key, err := testDB.CreateAPIKey(ctx, tenant.ID, account.ID, hash, "splunk-pull", "ABCDEFGH",
		[]string{"events:read"}, &expires, nil)
	if err != nil {
		t.Fatalf("create key: %v", err)
	}

	p, err := testDB.LookupServiceAccountToken(ctx, pki.HashToken(plaintext), time.Now())
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if p.TokenID != key.ID || p.UserID != account.ID || p.Role != "analyst" {
		t.Errorf("principal = %+v", p)
	}
	if len(p.Scopes) != 1 || p.Scopes[0] != "events:read" {
		t.Errorf("scopes = %v, want [events:read]", p.Scopes)
	}

	got, err := testDB.GetAPIKey(ctx, tenant.ID, key.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got.Name != "splunk-pull" || got.Prefix != "ABCDEFGH" || got.Role != "analyst" || !got.Usable(time.Now()) {
		t.Errorf("key = %+v", got)
	}
}

// A null expiry is "never": the lookup accepts the token at any time, and
// the legacy token list -- which scans the same column -- still reads.
func TestAnAPIKeyWithNoExpiryNeverExpires(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "api-keys-never")

	account, err := testDB.EnsureAPIKeyAccount(ctx, tenant.ID, "board-report", "board-report@api-keys.invalid", "analyst")
	if err != nil {
		t.Fatal(err)
	}
	plaintext, hash, _ := pki.NewServiceAccountToken()
	if _, err := testDB.CreateAPIKey(ctx, tenant.ID, account.ID, hash, "board-report", "x", []string{"incidents:read"}, nil, nil); err != nil {
		t.Fatal(err)
	}

	farFuture := time.Now().AddDate(50, 0, 0)
	if _, err := testDB.LookupServiceAccountToken(ctx, pki.HashToken(plaintext), farFuture); err != nil {
		t.Errorf("lookup fifty years on: %v", err)
	}
	tokens, err := testDB.ListServiceAccountTokens(ctx, tenant.ID, account.ID)
	if err != nil {
		t.Fatalf("list tokens: %v", err)
	}
	if len(tokens) != 1 || tokens[0].ExpiresAt != nil || !tokens[0].Usable(farFuture) {
		t.Errorf("tokens = %+v", tokens)
	}
}

func TestEnsureAPIKeyAccountReusesByNameAndRefusesARoleChange(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "api-keys-reuse")

	first, err := testDB.EnsureAPIKeyAccount(ctx, tenant.ID, "ci", "ci@api-keys.invalid", "analyst")
	if err != nil {
		t.Fatal(err)
	}
	again, err := testDB.EnsureAPIKeyAccount(ctx, tenant.ID, "ci", "ci@api-keys.invalid", "analyst")
	if err != nil {
		t.Fatal(err)
	}
	if again.ID != first.ID {
		t.Errorf("second ensure made a new account %s, want %s", again.ID, first.ID)
	}
	if _, err := testDB.EnsureAPIKeyAccount(ctx, tenant.ID, "ci", "ci@api-keys.invalid", "admin"); !errors.Is(err, store.ErrAPIKeyAccountMismatch) {
		t.Errorf("role change: err = %v, want ErrAPIKeyAccountMismatch", err)
	}
	if err := testDB.DisableServiceAccount(ctx, tenant.ID, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.EnsureAPIKeyAccount(ctx, tenant.ID, "ci", "ci@api-keys.invalid", "analyst"); !errors.Is(err, store.ErrAPIKeyAccountMismatch) {
		t.Errorf("disabled account: err = %v, want ErrAPIKeyAccountMismatch", err)
	}

	// Another tenant's account of the same name is unrelated.
	other := newTenant(t, "api-keys-reuse-other")
	theirs, err := testDB.EnsureAPIKeyAccount(ctx, other.ID, "ci", "ci@api-keys.invalid", "admin")
	if err != nil {
		t.Fatalf("other tenant: %v", err)
	}
	if theirs.ID == first.ID {
		t.Error("two tenants shared one api-key account")
	}
	if _, err := testDB.GetAPIKey(ctx, other.ID, uuid.Nil); err == nil {
		t.Error("GetAPIKey of a missing id returned no error")
	}
}
