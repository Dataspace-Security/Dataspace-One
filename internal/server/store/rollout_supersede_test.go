package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// A publish closes the rollout still moving in its scope as superseded, so it
// stops widening (migration 0060). It must not take that bundle back from the
// rings it already reached, nor be called "superseded" while the newer bundle
// has not reached them: before this, a bundle at the broad ring was marked
// superseded by a newer one that only entered the pilot ring, and the broad
// ring was served the last complete bundle again -- and stayed on it when the
// newer one was rolled back.
func TestASupersededRolloutKeepsItsRingsUntilANewerBundleReachesThem(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "rollout-supersede")
	key, err := env.DB.InsertSigningKey(ctx, store.SigningKeyRecord{
		TenantID: tenant.ID, PublicKey: make([]byte, 32), PrivateKey: []byte("sealed"),
	})
	if err != nil {
		t.Fatalf("insert signing key: %v", err)
	}
	publish := func(opt store.RolloutOptions) (store.Bundle, store.Rollout) {
		t.Helper()
		b, err := env.DB.InsertBundleFunc(ctx, tenant.ID, nil, nil, key.ID, 1,
			func(version int64) ([]byte, []byte, error) {
				return []byte(fmt.Sprintf(`{"version":%d}`, version)), []byte("sig"), nil
			})
		if err != nil {
			t.Fatalf("insert bundle: %v", err)
		}
		r, err := env.DB.CreateRolloutWith(ctx, tenant.ID, b.ID, opt)
		if err != nil {
			t.Fatalf("create rollout: %v", err)
		}
		return b, r
	}
	advanceTo := func(r store.Rollout, ring int16) {
		t.Helper()
		for at := r.Ring; at < ring; at++ {
			if _, err := env.DB.AdvanceRollout(ctx, tenant.ID, r.ID, at, time.Now()); err != nil {
				t.Fatalf("advance from ring %d: %v", at, err)
			}
		}
	}
	complete := func(r store.Rollout) {
		t.Helper()
		advanceTo(r, store.MaxRing)
		if _, err := env.DB.AdvanceRollout(ctx, tenant.ID, r.ID, store.MaxRing, time.Now()); err != nil {
			t.Fatalf("complete: %v", err)
		}
	}
	served := func(ring int16) int64 {
		t.Helper()
		b, err := env.DB.LatestBundleForRing(ctx, tenant.ID, nil, ring)
		if err != nil {
			t.Fatalf("latest bundle for ring %d: %v", ring, err)
		}
		return b.Version
	}
	statusOf := func(id uuid.UUID) string {
		t.Helper()
		list, err := env.DB.ListRollouts(ctx, tenant.ID, 50)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range list {
			if r.ID == id {
				return r.Status
			}
		}
		t.Fatalf("rollout %s not listed", id)
		return ""
	}
	moveStatuses := func(id uuid.UUID) []string {
		t.Helper()
		moves, _, err := env.DB.RolloutMoves(ctx, tenant.ID, 200, 0)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, m := range moves {
			if m.RolloutID == id {
				out = append(out, m.RolloutStatus)
			}
		}
		return out
	}

	// v1 everywhere; v2 reaches the broad ring.
	v1, r1 := publish(store.RolloutOptions{})
	complete(r1)
	v2, r2 := publish(store.RolloutOptions{})
	advanceTo(r2, store.RingBroad)
	if got := served(store.RingBroad); got != v2.Version {
		t.Fatalf("broad serves v%d before the new publish, want v%d", got, v2.Version)
	}

	// v3 is published: v2 stops widening, but broad keeps it.
	v3, r3 := publish(store.RolloutOptions{})
	if got := served(store.RingBroad); got != v2.Version {
		t.Errorf("broad serves v%d after v3 entered the pilot ring, want v%d (it regressed)", got, v2.Version)
	}
	if got := served(store.MaxRing); got != v1.Version {
		t.Errorf("general serves v%d, want v%d (v2 never reached it)", got, v1.Version)
	}
	if got := served(store.RingInternal); got != v3.Version {
		t.Errorf("pilot serves v%d, want v%d", got, v3.Version)
	}
	if got := statusOf(r2.ID); got != store.RolloutStatusStopped {
		t.Errorf("v2 at broad reads %q while v3 is only at the pilot ring, want %q", got, store.RolloutStatusStopped)
	}
	for _, st := range moveStatuses(r2.ID) {
		if st != store.RolloutStatusStopped {
			t.Errorf("v2's moves read %q, want %q", st, store.RolloutStatusStopped)
		}
	}
	// Nothing about it is rolling: the promoter cannot widen it.
	if active, err := env.DB.ActiveRollouts(ctx, tenant.ID); err != nil || len(active) != 1 || active[0].ID != r3.ID {
		t.Fatalf("active = %v, %v; want only v3", active, err)
	}

	// v3 is rolled back (v4 carries earlier content): broad still has v2, and
	// v2 is still not "superseded" -- the rolled-back v3 never reached it.
	v4, r4 := publish(store.RolloutOptions{RolledBack: &r3.ID})
	if got := statusOf(r3.ID); got != "rolled_back" {
		t.Errorf("v3 reads %q, want rolled_back", got)
	}
	if got := served(store.RingBroad); got != v2.Version {
		t.Errorf("broad serves v%d after v3's rollback, want v%d", got, v2.Version)
	}
	if got := served(store.RingCanary); got != v2.Version {
		t.Errorf("canary serves v%d, want v%d (v3 is rolled back, v4 is at the pilot ring)", got, v2.Version)
	}
	if got := statusOf(r2.ID); got != store.RolloutStatusStopped {
		t.Errorf("v2 reads %q after v3 was rolled back, want %q", got, store.RolloutStatusStopped)
	}

	// v4 reaches broad: now v2 is superseded, and broad runs v4.
	advanceTo(r4, store.RingBroad)
	if got := served(store.RingBroad); got != v4.Version {
		t.Errorf("broad serves v%d once v4 reached it, want v%d", got, v4.Version)
	}
	if got := statusOf(r2.ID); got != "superseded" {
		t.Errorf("v2 reads %q once v4 reached broad, want superseded", got)
	}
	// A complete rollout is untouched by the reading.
	if got := statusOf(r1.ID); got != "complete" {
		t.Errorf("v1 reads %q, want complete", got)
	}
}
