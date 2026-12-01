package store_test

// The regression this exists for: PutServerSettings upserts an updated_by
// value, and 0347 never created the column, so every save of the Settings >
// Server card failed with `column "updated_by" does not exist` (P0-1). The
// migration 0368 and this test keep the schema and the store code in sync.

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/storetest"
)

func TestServerSettingsRoundTrip(t *testing.T) {
	env := storetest.Start(t)
	tenant := env.NewTenant(t, "server-settings")
	ctx := context.Background()

	// A tenant that has never saved settings reads the zero value with the
	// ADR-0004 default: fail-closed off.
	s, err := env.DB.ServerSettings(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("ServerSettings: %v", err)
	}
	if s.FailClosedBlocking {
		t.Errorf("fresh tenant FailClosedBlocking = true, want the ADR-0004 default false")
	}

	now := time.Now().UTC()
	updates := s
	updates.InstanceName = "qa-acme-1"
	updates.FailClosedBlocking = true
	updates.BackupRetention = 30
	if err := env.DB.PutServerSettings(ctx, tenant.ID, updates, nil, now); err != nil {
		t.Fatalf("PutServerSettings: %v", err)
	}

	got, err := env.DB.ServerSettings(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("ServerSettings after put: %v", err)
	}
	if got.InstanceName != "qa-acme-1" || !got.FailClosedBlocking || got.BackupRetention != 30 {
		t.Errorf("round-trip = {%q failClosed=%v retention=%d}, want {qa-acme-1 true 30}",
			got.InstanceName, got.FailClosedBlocking, got.BackupRetention)
	}
	if got.UpdatedAt.IsZero() {
		t.Errorf("UpdatedAt not set after put")
	}
}
