package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// The billing ledger: the plan columns round-trip, invoice numbers count
// per tenant per year, and none of it crosses a tenant boundary.

func TestBillingStateDefaultsAndRoundTrips(t *testing.T) {
	ctx := context.Background()
	tenant := env.NewTenant(t, "billing-state")

	s, err := testDB.BillingState(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if s.Plan != "trial" || s.Cycle != "monthly" || s.SeatLimit != 25 || s.Region != "ap-south-1" {
		t.Errorf("defaults = %+v", s)
	}
	if s.PendingPlan != nil || s.PeriodEndsAt != nil || s.CancelAtPeriodEnd {
		t.Errorf("a new tenant has a pending change: %+v", s)
	}

	end := time.Now().Add(30 * 24 * time.Hour).Truncate(time.Microsecond)
	pending := "starter"
	s.Plan, s.Cycle, s.SeatLimit = "team", "yearly", 150
	s.PendingPlan, s.PeriodEndsAt, s.CancelAtPeriodEnd = &pending, &end, true
	if err := testDB.SetBillingState(ctx, tenant.ID, s); err != nil {
		t.Fatal(err)
	}
	got, err := testDB.BillingState(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Plan != "team" || got.Cycle != "yearly" || got.SeatLimit != 150 ||
		got.PendingPlan == nil || *got.PendingPlan != "starter" ||
		got.PeriodEndsAt == nil || !got.PeriodEndsAt.Equal(end) || !got.CancelAtPeriodEnd {
		t.Errorf("round trip = %+v", got)
	}

	if err := testDB.SetBillingState(ctx, tenant.ID, store.BillingState{SeatLimit: -1}); err == nil {
		t.Error("a negative seat limit was stored")
	}
}

func TestInvoiceNumbersCountPerTenantPerYear(t *testing.T) {
	ctx := context.Background()
	a := env.NewTenant(t, "invoices-a")
	b := env.NewTenant(t, "invoices-b")

	issued := time.Date(2026, time.October, 1, 10, 0, 0, 0, time.UTC)
	issue := func(tenant store.Tenant, at time.Time) store.Invoice {
		t.Helper()
		inv, err := testDB.IssueInvoice(ctx, tenant.ID, store.Invoice{
			PeriodStart: at, PeriodEnd: at.AddDate(0, 1, 0), Seats: 25,
			AmountPaise: 2750_00, Status: "open", CreatedAt: at,
		})
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		return inv
	}

	first := issue(a, issued)
	second := issue(a, issued.AddDate(0, 1, 0))
	other := issue(b, issued)
	nextYear := issue(a, issued.AddDate(1, 0, 0))

	if first.Number != "INV-2026-0001" || second.Number != "INV-2026-0002" {
		t.Errorf("tenant A numbers %s, %s", first.Number, second.Number)
	}
	// Tenant B starts its own sequence: it must not learn how many invoices
	// A has from a gap in its own.
	if other.Number != "INV-2026-0001" {
		t.Errorf("tenant B's first number %s", other.Number)
	}
	if nextYear.Number != "INV-2027-0001" {
		t.Errorf("next year's number %s", nextYear.Number)
	}
	if first.Currency != "INR" || first.PDFURL != nil {
		t.Errorf("defaults = %+v", first)
	}

	list, err := testDB.ListInvoices(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 || list[0].Number != "INV-2027-0001" {
		t.Errorf("A's ledger = %d rows, first %s; want 3 newest first", len(list), list[0].Number)
	}
	listB, _ := testDB.ListInvoices(ctx, b.ID)
	if len(listB) != 1 {
		t.Errorf("B's ledger has %d rows, want only its own", len(listB))
	}

	if _, err := testDB.IssueInvoice(ctx, a.ID, store.Invoice{PeriodStart: issued, PeriodEnd: issued}); err == nil {
		t.Error("an empty period was invoiced")
	}
}

func TestBillingDetailsUpsertAndStayPerTenant(t *testing.T) {
	ctx := context.Background()
	a := env.NewTenant(t, "details-a")
	b := env.NewTenant(t, "details-b")

	d, err := testDB.BillingDetails(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d.PaymentMethodKind != "none" || d.LegalName != "" {
		t.Errorf("unset details = %+v", d)
	}

	if _, err := testDB.SetBillingDetails(ctx, a.ID, store.BillingDetails{
		LegalName: " Alpha Bank Limited ", GSTIN: "27aaaca1234f1z5", InvoiceEmail: "ap@alpha.example",
		PaymentMethodKind: "invoice",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := testDB.SetBillingDetails(ctx, a.ID, store.BillingDetails{
		LegalName: "Alpha Bank Limited", GSTIN: "27AAACA1234F1Z5", InvoiceEmail: "ap@alpha.example",
		PONumber: "PO-9", PaymentMethodKind: "invoice",
	}); err != nil {
		t.Fatalf("second save: %v", err)
	}
	got, _ := testDB.BillingDetails(ctx, a.ID)
	if got.LegalName != "Alpha Bank Limited" || got.GSTIN != "27AAACA1234F1Z5" || got.PONumber != "PO-9" || got.UpdatedAt == nil {
		t.Errorf("details = %+v", got)
	}
	if _, err := testDB.SetBillingDetails(ctx, a.ID, store.BillingDetails{PaymentMethodKind: "cheque"}); err == nil {
		t.Error("an unknown payment method was stored")
	}

	other, _ := testDB.BillingDetails(ctx, b.ID)
	if other.LegalName != "" {
		t.Errorf("tenant B reads tenant A's details: %+v", other)
	}
}

func TestPlanChangesAreRecordedNewestFirst(t *testing.T) {
	ctx := context.Background()
	tenant := env.NewTenant(t, "plan-changes")
	base := time.Date(2026, time.June, 1, 0, 0, 0, 0, time.UTC)

	for i, step := range []struct{ from, to string }{{"trial", "starter"}, {"starter", "team"}} {
		if _, err := testDB.RecordPlanChange(ctx, tenant.ID, store.PlanChange{
			FromPlan: step.from, ToPlan: step.to, EffectiveAt: base.AddDate(0, i, 0), Actor: "owner@x.example",
		}); err != nil {
			t.Fatal(err)
		}
	}
	list, err := testDB.ListPlanChanges(ctx, tenant.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 || list[0].ToPlan != "team" || list[1].ToPlan != "starter" {
		t.Errorf("history = %+v", list)
	}
}

func TestDueBillingTenantsFindsOnlyEndedPeriods(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	due := env.NewTenant(t, "due")
	notYet := env.NewTenant(t, "not-yet")
	trial := env.NewTenant(t, "still-trial")
	ended := env.NewTenant(t, "ended")

	set := func(tenant store.Tenant, plan string, end time.Time) {
		t.Helper()
		s, _ := testDB.BillingState(ctx, tenant.ID)
		s.Plan, s.PeriodEndsAt = plan, &end
		if err := testDB.SetBillingState(ctx, tenant.ID, s); err != nil {
			t.Fatal(err)
		}
	}
	set(due, "team", now.Add(-time.Hour))
	set(notYet, "team", now.Add(time.Hour))
	set(ended, "cancelled", now.Add(-time.Hour))

	ids, err := testDB.DueBillingTenants(ctx, now)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		seen[id.String()] = true
	}
	if !seen[due.ID.String()] {
		t.Error("the tenant whose period ended is not due")
	}
	for name, tenant := range map[string]store.Tenant{"not yet": notYet, "trial": trial, "cancelled": ended} {
		if seen[tenant.ID.String()] {
			t.Errorf("%s tenant is listed as due", name)
		}
	}
}
