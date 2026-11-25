package store_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Tamper protection can be switched on and off any number of times. The
// first switch stores the uninstall key; every later one keeps it. The
// second switch used to fail: the upsert's insert half carried a nil key,
// and Postgres rejects a NOT NULL violation before it looks for the
// conflicting row.
func TestTamperProtectionTogglesRepeatedlyAndKeepsItsKey(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "toggle")
	key := []byte("sealed-uninstall-key-0123456789ab")

	first, err := testDB.SetTamperProtection(ctx, tenant.ID, true, key, nil)
	if err != nil || !first.TamperProtection {
		t.Fatalf("first switch on: %+v %v", first, err)
	}
	version := first.Version
	for i, on := range []bool{false, true, false, true} {
		got, err := testDB.SetTamperProtection(ctx, tenant.ID, on, nil, nil)
		if err != nil {
			t.Fatalf("switch %d (to %v): %v", i+2, on, err)
		}
		if got.TamperProtection != on || got.Version <= version {
			t.Fatalf("switch %d: protection=%v version=%d, want %v and > %d", i+2, got.TamperProtection, got.Version, on, version)
		}
		version = got.Version
	}
	keys, err := testDB.AgentSecurityKeysFor(ctx, tenant.ID)
	if err != nil || !bytes.Equal(keys.Current, key) {
		t.Fatalf("uninstall key after repeated switching = %q (%v), want the first one kept", keys.Current, err)
	}

	// No row and no key: nothing to keep, so it is refused rather than
	// inventing a row without a key.
	other := newTenant(t, "unset")
	if _, err := testDB.SetTamperProtection(ctx, other.ID, true, nil, nil); !errors.Is(err, store.ErrAgentSecurityUnset) {
		t.Errorf("switch with no row and no key: %v, want ErrAgentSecurityUnset", err)
	}
}
