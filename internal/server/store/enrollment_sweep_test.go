package store_test

import (
	"context"
	"crypto/rand"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

func TestSweepEnrollmentTokensClosesExpiredAndExhaustedOnly(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "token-sweep")
	now := time.Now().UTC().Truncate(time.Microsecond)

	expired := mustToken(t, tenant, "expired-unused", 0, now.Add(-time.Hour))
	exhausted := mustToken(t, tenant, "spent", 1, now.Add(24*time.Hour))
	if _, err := testDB.RedeemEnrollmentToken(ctx, exhausted.hash, now); err != nil {
		t.Fatalf("redeem: %v", err)
	}
	live := mustToken(t, tenant, "golden", 0, now.Add(24*time.Hour))

	// The sweep is a global cross-tenant pass, and the shared test database
	// carries tokens other tests minted earlier (exhausted by a redemption
	// race, for instance). So the count is "at least my two", not exactly two;
	// the per-token checks below are what pin the behaviour -- the live one
	// stays, the two closeable ones close, and the second pass is a no-op.
	n, err := testDB.SweepEnrollmentTokens(ctx, now)
	if err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if n < 2 {
		t.Fatalf("closed %d tokens, want at least 2 (expired and exhausted)", n)
	}
	// A second pass is a no-op, so two replicas do not double-audit.
	n, err = testDB.SweepEnrollmentTokens(ctx, now)
	if err != nil || n != 0 {
		t.Fatalf("second sweep = %d, %v; want 0, nil", n, err)
	}

	tokens, err := testDB.ListEnrollmentTokens(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	byLabel := map[string]store.EnrollmentToken{}
	for _, tok := range tokens {
		byLabel[tok.Label] = tok
	}
	if byLabel["expired-unused"].RevokedAt == nil || byLabel["spent"].RevokedAt == nil {
		t.Fatal("expired and exhausted tokens should be revoked")
	}
	if byLabel["golden"].RevokedAt != nil {
		t.Fatal("an unused token still inside its window must stay")
	}
	if _, err := testDB.RedeemEnrollmentToken(ctx, live.hash, now); err != nil {
		t.Fatalf("live token should still redeem: %v", err)
	}
	if _, err := testDB.RedeemEnrollmentToken(ctx, expired.hash, now); err == nil {
		t.Fatal("expired token redeemed after the sweep")
	}
}

type mintedToken struct {
	id   store.EnrollmentToken
	hash []byte
}

func mustToken(t *testing.T, tenant store.Tenant, label string, maxUses int, exp time.Time) mintedToken {
	t.Helper()
	hash := make([]byte, 32)
	if _, err := rand.Read(hash); err != nil {
		t.Fatal(err)
	}
	tok, err := testDB.CreateEnrollmentToken(context.Background(), store.EnrollmentToken{
		TenantID: tenant.ID, Label: label, MaxUses: maxUses, ExpiresAt: exp,
	}, hash)
	if err != nil {
		t.Fatalf("create %s: %v", label, err)
	}
	return mintedToken{id: tok, hash: hash}
}
