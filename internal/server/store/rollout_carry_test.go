package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// v2 plan item 7: when a release is replaced, the new one may carry on from
// the ring the old one had reached instead of starting at the pilot ring.
func TestAReplacementReleaseCanCarryOnFromTheRingTheOldOneReached(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "rollout-carry")
	key, err := env.DB.InsertSigningKey(ctx, store.SigningKeyRecord{
		TenantID: tenant.ID, PublicKey: make([]byte, 32), PrivateKey: []byte("sealed"),
	})
	if err != nil {
		t.Fatal(err)
	}
	publish := func(opt store.RolloutOptions) store.Rollout {
		t.Helper()
		b, err := env.DB.InsertBundleFunc(ctx, tenant.ID, nil, nil, key.ID, 1,
			func(version int64) ([]byte, []byte, error) {
				return []byte(fmt.Sprintf(`{"version":%d}`, version)), []byte("sig"), nil
			})
		if err != nil {
			t.Fatal(err)
		}
		r, err := env.DB.CreateRolloutWith(ctx, tenant.ID, b.ID, opt)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	// Nothing to replace: carry has nothing to carry, so it starts at the pilot.
	first := publish(store.RolloutOptions{AutoPromote: true, CarryRing: true})
	if first.Ring != store.RingInternal {
		t.Fatalf("with nothing to replace the pilot ring is the start, got %d", first.Ring)
	}
	for at := first.Ring; at < store.RingEarly; at++ {
		if _, err := env.DB.AdvanceRollout(ctx, tenant.ID, first.ID, at, time.Now()); err != nil {
			t.Fatal(err)
		}
	}

	// Without the option a replacement starts again at the pilot.
	again := publish(store.RolloutOptions{AutoPromote: true})
	if again.Ring != store.RingInternal {
		t.Fatalf("a replacement without carry starts at the pilot, got %d", again.Ring)
	}
	// Bring it back to the early ring, then replace it carrying on.
	for at := again.Ring; at < store.RingEarly; at++ {
		if _, err := env.DB.AdvanceRollout(ctx, tenant.ID, again.ID, at, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	carried := publish(store.RolloutOptions{AutoPromote: true, CarryRing: true})
	if carried.Ring != store.RingEarly {
		t.Fatalf("carrying on starts at the early ring, got %d", carried.Ring)
	}
	// An emergency publish never carries.
	emergency := publish(store.RolloutOptions{AutoPromote: true, CarryRing: true, Speed: "emergency"})
	if emergency.Ring != store.RingInternal {
		t.Fatalf("an emergency publish starts at the pilot, got %d", emergency.Ring)
	}
}
