package store_test

import (
	"context"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// The superadmin plane's store surface: the deployment-wide price catalogue,
// the global kill switch, the slug->id resolver, and the Phase-4 meter fix
// (a group id that is a substring of another must not over-count).

func TestFeaturePriceCatalogueCRUD(t *testing.T) {
	ctx := context.Background()

	// The seed catalogue (migration 0069) is present.
	rows, err := testDB.ListFeaturePrices(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("seed catalogue is empty")
	}

	// Upsert changes a price.
	if err := testDB.UpsertFeaturePrice(ctx, store.FeaturePrice{
		Product: "dlp", Feature: "siem", PricePaise: 4242, IsDefault: false,
	}); err != nil {
		t.Fatalf("upsert: %v", err)
	}
	rows, _ = testDB.ListFeaturePrices(ctx)
	var found bool
	for _, r := range rows {
		if r.Product == "dlp" && r.Feature == "siem" {
			found = true
			if r.PricePaise != 4242 {
				t.Errorf("siem price = %d, want 4242 after upsert", r.PricePaise)
			}
		}
	}
	if !found {
		t.Error("siem not in the catalogue after upsert")
	}

	// A negative price is refused.
	if err := testDB.UpsertFeaturePrice(ctx, store.FeaturePrice{
		Product: "dlp", Feature: "siem", PricePaise: -1,
	}); err == nil {
		t.Error("a negative price was accepted")
	}

	// Delete removes it; deleting again is a no-op.
	if err := testDB.DeleteFeaturePrice(ctx, "dlp", "siem"); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := testDB.DeleteFeaturePrice(ctx, "dlp", "siem"); err != nil {
		t.Fatalf("delete again: %v", err)
	}
}

func TestKillSwitchSetAndClear(t *testing.T) {
	ctx := context.Background()

	if err := testDB.SetKillSwitch(ctx, "dlp", "siem", "incident-123"); err != nil {
		t.Fatalf("set: %v", err)
	}
	// Idempotent: setting again refreshes the reason.
	if err := testDB.SetKillSwitch(ctx, "dlp", "siem", "incident-124"); err != nil {
		t.Fatalf("set again: %v", err)
	}

	rows, err := testDB.ListKillSwitches(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var reason string
	var present bool
	for _, k := range rows {
		if k.Product == "dlp" && k.Feature == "siem" {
			present, reason = true, k.Reason
		}
	}
	if !present {
		t.Fatal("kill switch not present after set")
	}
	if reason != "incident-124" {
		t.Errorf("reason = %q, want the refreshed one", reason)
	}

	if err := testDB.ClearKillSwitch(ctx, "dlp", "siem"); err != nil {
		t.Fatalf("clear: %v", err)
	}
	rows, _ = testDB.ListKillSwitches(ctx)
	for _, k := range rows {
		if k.Product == "dlp" && k.Feature == "siem" {
			t.Error("kill switch still present after clear")
		}
	}
	// Clearing a missing switch is a no-op.
	if err := testDB.ClearKillSwitch(ctx, "dlp", "siem"); err != nil {
		t.Fatalf("clear missing: %v", err)
	}
}

func TestTenantIDBySlug(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "lookup-co")

	got, err := testDB.TenantIDBySlug(ctx, tenant.Slug)
	if err != nil {
		t.Fatalf("by slug: %v", err)
	}
	if got != tenant.ID {
		t.Errorf("TenantIDBySlug = %v, want %v", got, tenant.ID)
	}

	if _, err := testDB.TenantIDBySlug(ctx, "no-such-slug"); err == nil {
		t.Error("an unknown slug resolved to a tenant")
	}
}

// TestMeterFeaturePatcherGroupDoesNotOverMatch pins the Phase-4 note (b) fix:
// a group id that is a substring of another ("g1" inside "g12") must not be
// counted. The groups column is a space-joined list; the delimiter-aware match
// in MeterFeature requires a whole-token hit.
func TestMeterFeaturePatcherGroupDoesNotOverMatch(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "patcher-meter")
	conn := adminConn(t) // superuser: seeds rows across RLS for the fixture

	// One endpoint whose only group is "g12". A group assignment for "g1" must
	// NOT count it; an assignment for "g12" must.
	seedEndpoint := func(endpointID, groups string) {
		if _, err := conn.Exec(ctx, `
			insert into patch_endpoints
			    (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
			     groups, site, last_seen, agent_version, enrolled_at, secret_hash)
			values ($1, $2, $3, 'h', 'windows', '10', 19045, 'x64',
			        $4, 'hq', '', '1.0', '', $5)`,
			uuid.New(), tenant.ID, endpointID, groups, endpointID+"-secret"); err != nil {
			t.Fatalf("seed endpoint %s: %v", endpointID, err)
		}
	}
	seedEndpoint("ep-a", "g12")
	seedEndpoint("ep-b", "g1 g3") // genuinely in g1

	assign := func(targetID string) {
		if err := testDB.SetFeatureAssignment(ctx, tenant.ID, store.FeatureAssignment{
			TenantID: tenant.ID, Scope: "group", TargetID: targetID,
			Product: "patcher", Feature: "staged_rollout", Enabled: true,
		}); err != nil {
			t.Fatalf("assign %s: %v", targetID, err)
		}
	}

	// A g1 group assignment counts only ep-b (truly in g1), NOT ep-a (in g12).
	assign("g1")
	n, err := testDB.MeterFeature(ctx, tenant.ID, "patcher", "staged_rollout")
	if err != nil {
		t.Fatalf("meter after g1: %v", err)
	}
	if n != 1 {
		t.Errorf("g1 matched %d endpoints, want 1 (ep-b only; ep-a is in g12, not g1)", n)
	}

	// Adding a g12 assignment now brings ep-a in too: two distinct endpoints.
	assign("g12")
	n, err = testDB.MeterFeature(ctx, tenant.ID, "patcher", "staged_rollout")
	if err != nil {
		t.Fatalf("meter after g12: %v", err)
	}
	if n != 2 {
		t.Errorf("g1+g12 matched %d endpoints, want 2", n)
	}
}
