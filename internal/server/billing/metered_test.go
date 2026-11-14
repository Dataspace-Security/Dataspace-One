package billing_test

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/billing/providers"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// The metered invoice builder, proved against Postgres: the lines are the
// per-endpoint metering a tenant actually ran this period, the total is
// their sum, and the reference the provider mints rides on the invoice row
// -- which is what the webhook ingress resolves its events against.

func meteredFixture(t *testing.T) (*storetest.Env, context.Context, store.Tenant) {
	// Isolated: the builder reads the tenant's whole entitlement set and the
	// meter joins the tenant's devices, so the shared database's leftover
	// rows would read as lines the tenant did not buy.
	env := storetest.NewIsolatedEnv(t, "billing-metered")
	tenant := env.NewTenant(t, "metered")
	return env, context.Background(), tenant
}

// The provider used by the tests is the dry-run: it mints a reference,
// which is the property under test here -- the one the ledger stores on the
// invoice row and the ingress later matches.
func testProvider() *providers.DryRun { return providers.New(providers.Options{}) }

func TestMeteredInvoiceIsThePerEndpointUsagePriced(t *testing.T) {
	env, ctx, tenant := meteredFixture(t)
	db := env.DB
	now := time.Date(2026, time.September, 1, 0, 0, 0, 0, time.UTC)
	periodStart := now.AddDate(0, -1, 0)

	// The tenant bought the DLP siem add-on and ran it on two live
	// endpoints: one in a group, one of its own. The meter counts two, so
	// the invoice is 2 x 1500 paise from the live sheet, not a per-seat
	// number and not the placeholder.
	group, err := db.CreateDeviceGroup(ctx, tenant.ID, "hq")
	if err != nil {
		t.Fatalf("create group: %v", err)
	}
	// It lands in the group at enrollment: the meter joins the device
	// row's device_group_id to the assignment's target.
	if _, err := db.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, DeviceGroupID: &group.ID,
		MachineID: "metered-laptop-1", Hostname: "metered-laptop-1", OS: "windows",
	}); err != nil {
		t.Fatalf("enroll in-group device: %v", err)
	}
	solo, err := db.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: "metered-laptop-2",
		Hostname: "metered-laptop-2", OS: "windows",
	})
	if err != nil {
		t.Fatalf("enroll solo device: %v", err)
	}
	if err := db.SetTenantEntitlement(ctx, tenant.ID, store.Entitlement{
		TenantID: tenant.ID, Product: "dlp", AllowedFeatures: []string{"siem"},
	}); err != nil {
		t.Fatalf("entitlement: %v", err)
	}
	// The feature is on for the whole group and for the one machine of its
	// own: two distinct endpoints, counted once each.
	if err := db.SetFeatureAssignment(ctx, tenant.ID, store.FeatureAssignment{
		TenantID: tenant.ID, Scope: "group", TargetID: group.ID.String(),
		Product: "dlp", Feature: "siem", Enabled: true,
	}); err != nil {
		t.Fatalf("group assignment: %v", err)
	}
	if err := db.SetFeatureAssignment(ctx, tenant.ID, store.FeatureAssignment{
		TenantID: tenant.ID, Scope: "device", TargetID: solo.ID.String(),
		Product: "dlp", Feature: "siem", Enabled: true,
	}); err != nil {
		t.Fatalf("device assignment: %v", err)
	}

	src := billing.NewTablePriceSource([]billing.TablePrice{
		{Product: billing.ProductDLP, Feature: billing.FeatureSIEM, Paise: 1500},
	})
	provider := testProvider()
	inv, err := billing.IssueMeteredInvoice(ctx, db, slog.New(slog.DiscardHandler), provider,
		src, billing.KillSet{}, tenant.ID, periodStart, now, now)
	if err != nil {
		t.Fatalf("issue metered invoice: %v", err)
	}

	// One line: the siem feature, two endpoints, priced by the live sheet.
	if len(inv.Lines) != 1 {
		t.Fatalf("lines = %+v, want one siem line", inv.Lines)
	}
	line := inv.Lines[0]
	if line.Product != "dlp" || line.Feature != "siem" || line.Endpoints != 2 ||
		line.UnitPaise != 1500 || line.AmountPaise != 3000 {
		t.Errorf("siem line = %+v, want 2 endpoints at 1500 paise", line)
	}
	if inv.Invoice.AmountPaise != 3000 {
		t.Errorf("invoice total = %d paise, want the lines' sum 3000", inv.Invoice.AmountPaise)
	}
	// The dry-run mints a reference and says the collection went through;
	// the ledger stores both on the row, which is the whole point of the
	// column 0087 added.
	if inv.Invoice.Status != billing.InvoicePaid || inv.Invoice.Reference == "" {
		t.Errorf("invoice = status %s reference %q, want paid with a provider reference",
			inv.Invoice.Status, inv.Invoice.Reference)
	}
	// The rows that were written are the ones the ledger reads back, in
	// catalogue order: a reconciliation that re-issues the period replaces
	// them line-by-line, not appends to them.
	got, err := db.InvoiceLinesFor(ctx, tenant.ID, inv.Invoice.ID)
	if err != nil {
		t.Fatalf("read lines: %v", err)
	}
	if len(got) != 1 || got[0].Feature != "siem" || got[0].Endpoints != 2 || got[0].AmountPaise != 3000 {
		t.Errorf("stored lines = %+v, want the one siem line", got)
	}
}

func TestMeteredInvoiceWithholdsAKilledFeature(t *testing.T) {
	env, ctx, tenant := meteredFixture(t)
	db := env.DB
	now := time.Date(2026, time.September, 1, 0, 0, 0, 0, time.UTC)

	// Two paid features metered on the same two machines; the kill switch
	// takes discovery out before the meter is read, so the invoice is the
	// siem line alone.
	if err := db.SetTenantEntitlement(ctx, tenant.ID, store.Entitlement{
		TenantID: tenant.ID, Product: "dlp", AllowedFeatures: []string{"siem", "discovery"},
	}); err != nil {
		t.Fatalf("entitlement: %v", err)
	}
	devices := map[string]store.Device{}
	for _, machine := range []string{"kill-a", "kill-b"} {
		d, err := db.EnrollDevice(ctx, store.Device{
			TenantID: tenant.ID, MachineID: machine, Hostname: machine, OS: "windows",
		})
		if err != nil {
			t.Fatalf("enroll %s: %v", machine, err)
		}
		devices[machine] = d
	}
	assign := func(feature string) {
		t.Helper()
		for _, d := range devices {
			if err := db.SetFeatureAssignment(ctx, tenant.ID, store.FeatureAssignment{
				TenantID: tenant.ID, Scope: "device", TargetID: d.ID.String(),
				Product: "dlp", Feature: feature, Enabled: true,
			}); err != nil {
				t.Fatalf("assign %s: %v", feature, err)
			}
		}
	}
	assign("siem")
	assign("discovery")

	kills := billing.NewKillSet(map[billing.Product][]billing.Feature{
		billing.ProductDLP: {billing.FeatureDiscovery},
	})
	inv, err := billing.IssueMeteredInvoice(ctx, db, slog.New(slog.DiscardHandler),
		testProvider(), billing.CataloguePrices{}, kills,
		tenant.ID, now.AddDate(0, -1, 0), now, now)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	// The killed feature is withheld before it is metered: exactly one line,
	// the siem one, at the catalogue placeholder 1500 paise x 2 endpoints.
	if len(inv.Lines) != 1 || inv.Lines[0].Feature != "siem" || inv.Lines[0].Endpoints != 2 {
		t.Fatalf("lines = %+v, want the siem line alone (killed discovery withheld)", inv.Lines)
	}
	if inv.Invoice.AmountPaise != 3000 {
		t.Errorf("total = %d paise, want 2 x 1500", inv.Invoice.AmountPaise)
	}
}

func TestMeteredInvoiceSaysNothingToInvoiceHonest(t *testing.T) {
	env, ctx, tenant := meteredFixture(t)
	now := time.Date(2026, time.September, 1, 0, 0, 0, 0, time.UTC)
	// No entitlement row at all: the tenant bought no product add-on, so
	// the answer is ErrNoMetering, not an error the caller should retry --
	// it is the honest "there is nothing to invoice for this period".
	_, err := billing.IssueMeteredInvoice(ctx, env.DB, slog.New(slog.DiscardHandler),
		billing.Manual{}, billing.CataloguePrices{}, billing.KillSet{},
		tenant.ID, now.AddDate(0, -1, 0), now, now)
	if !errors.Is(err, billing.ErrNoMetering) {
		t.Errorf("no entitlement: %v, want ErrNoMetering (the honest 'nothing to invoice')", err)
	}
}
