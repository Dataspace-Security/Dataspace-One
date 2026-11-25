package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// RolloutChangesSince is the database-visible signal that lets a promotion made
// on one replica wake long-polls held on another (migration 0078). The trigger
// must bump updated_at on every update, and the query must name only tenants
// whose rollout changed after the cutoff.
func TestRolloutChangesSinceNamesOnlyTenantsWhoseRolloutChanged(t *testing.T) {
	ctx := context.Background()
	changed := newTenant(t, "rollout-changed")
	untouched := newTenant(t, "rollout-untouched")

	startRollout := func(tenantID uuid.UUID) store.Rollout {
		t.Helper()
		key, err := env.DB.InsertSigningKey(ctx, store.SigningKeyRecord{
			TenantID: tenantID, PublicKey: make([]byte, 32), PrivateKey: []byte("sealed"),
		})
		if err != nil {
			t.Fatalf("insert signing key: %v", err)
		}
		b, err := env.DB.InsertBundleFunc(ctx, tenantID, nil, nil, key.ID, 1,
			func(version int64) (payload, signature []byte, err error) {
				return []byte(fmt.Sprintf(`{"version":%d}`, version)), []byte("sig"), nil
			})
		if err != nil {
			t.Fatalf("insert bundle: %v", err)
		}
		r, err := env.DB.CreateRollout(ctx, tenantID, b.ID, false)
		if err != nil {
			t.Fatalf("create rollout: %v", err)
		}
		return r
	}
	rolloutA := startRollout(changed.ID)
	rolloutB := startRollout(untouched.ID)

	// Take the cutoff from the database's own clock (the column is stamped by
	// now() in the server), not the test host's, so the comparison cannot be
	// skewed by two machines disagreeing about the time.
	var since time.Time
	if err := adminConn(t).QueryRow(ctx,
		`select max(updated_at) from policy_rollouts where id in ($1, $2)`,
		rolloutA.ID, rolloutB.ID).Scan(&since); err != nil {
		t.Fatalf("read updated_at: %v", err)
	}

	got, err := env.DB.RolloutChangesSince(ctx, since)
	if err != nil {
		t.Fatalf("RolloutChangesSince before any change: %v", err)
	}
	for _, id := range got {
		if id == changed.ID || id == untouched.ID {
			t.Errorf("tenant %s reported as changed before any rollout update", id)
		}
	}

	if _, err := env.DB.AdvanceRollout(ctx, changed.ID, rolloutA.ID, store.RingInternal, time.Now()); err != nil {
		t.Fatalf("advance rollout: %v", err)
	}

	got, err = env.DB.RolloutChangesSince(ctx, since)
	if err != nil {
		t.Fatalf("RolloutChangesSince after advance: %v", err)
	}
	var sawChanged bool
	for _, id := range got {
		switch id {
		case changed.ID:
			sawChanged = true
		case untouched.ID:
			t.Errorf("the untouched tenant was reported as changed")
		}
	}
	if !sawChanged {
		t.Errorf("the tenant whose rollout was advanced was not reported; got %v", got)
	}
}
