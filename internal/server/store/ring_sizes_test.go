package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// The default sizes give every device the ring the fixed cutoffs always did,
// so upgrading moves nobody.
func TestDefaultRingSizesKeepEveryDevicesRing(t *testing.T) {
	counts := map[int16]int{}
	for i := 0; i < 20000; i++ {
		id := uuid.New()
		r := store.RingForSizes(id, store.DefaultRingSizes)
		if r != store.RingFor(id) {
			t.Fatal("default sizes disagree with RingFor")
		}
		counts[r]++
	}
	// Roughly 1 / 9 / 40 / 50 percent.
	if counts[store.RingCanary] < 100 || counts[store.RingCanary] > 320 || counts[store.RingGeneral] < 9500 {
		t.Fatalf("distribution %v", counts)
	}
	for _, bad := range []store.RingSizes{{0, 10, 50}, {5, 5, 50}, {1, 60, 50}, {1, 10, 100}} {
		if bad.Validate() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// Changing the sizes re-derives unpinned devices at once and leaves pinned
// ones where a person put them.
func TestSetRingSizesMovesUnpinnedDevicesOnly(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "rings")
	var ids []uuid.UUID
	for i := 0; i < 60; i++ {
		d := enrollTestDevice(t, tenant, "RING-"+uuid.NewString()[:8])
		ids = append(ids, d.ID)
	}
	pinned := ids[0]
	if err := testDB.PinDeviceRing(ctx, tenant.ID, pinned, store.RingInternal); err != nil {
		t.Fatal(err)
	}
	// Everything but general shrinks to nothing... nearly: canary 0.1,
	// early 0.2, broad 0.3 puts almost every device in general.
	moved, err := testDB.SetRingSizes(ctx, tenant.ID, store.RingSizes{Canary: 0.1, Early: 0.2, Broad: 0.3}, "admin", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	devices, _ := testDB.ListDevices(ctx, tenant.ID)
	general := 0
	for _, d := range devices {
		if d.ID == pinned {
			if d.RolloutRing != store.RingInternal {
				t.Fatalf("a pinned device moved to %d", d.RolloutRing)
			}
			continue
		}
		if d.RolloutRing == store.RingGeneral {
			general++
		}
	}
	if general < 55 || moved == 0 {
		t.Fatalf("general %d moved %d", general, moved)
	}
	got, _ := testDB.RingSizesOf(ctx, tenant.ID)
	if got.Broad != 0.3 {
		t.Fatalf("sizes %+v", got)
	}
	// A device enrolled now takes the tenant's sizes too.
	d := enrollTestDevice(t, tenant, "RING-NEW")
	if want := store.RingForSizes(d.ID, got); d.RolloutRing != want {
		t.Fatalf("new device ring %d, want %d", d.RolloutRing, want)
	}
}
