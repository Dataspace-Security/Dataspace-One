package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// The operator's spend read: a paid-plan tenant is listed with its dunning
// state and residency pin, a trial is not (it is not revenue), and the
// invoice ledger is aggregated by status.

// CostReport is a deployment-wide read, so this test needs the whole
// database to itself: it asserts exact tenant counts and invoice bucket
// totals, which every other test's tenants and invoices would pollute on
// the shared Env.
func TestCostReportListsPaidPlansAndAggregatesInvoices(t *testing.T) {
	env := storetest.NewIsolatedEnv(t, "costreport")
	ctx := context.Background()
	paid := env.NewTenant(t, "cost-paid")
	// A trial is not revenue: it is listed nowhere in the report. Created
	// only to prove its absence from the read is the trial's, not a fixture
	// that never existed.
	_ = env.NewTenant(t, "cost-trial")

	// A live subscription on a priced plan, in dunning grace, pinned to a
	// region.
	if err := env.DB.SetBillingState(ctx, paid.ID, store.BillingState{
		Plan: "team", Cycle: "monthly", SeatLimit: 50,
	}); err != nil {
		t.Fatalf("set billing state: %v", err)
	}
	graceAt := time.Now()
	if err := env.DB.SetDunningState(ctx, paid.ID, store.DunningState{
		State: "grace", At: &graceAt,
	}); err != nil {
		t.Fatalf("set dunning state: %v", err)
	}
	if err := env.DB.SetTenantDataResidency(ctx, paid.ID, "eu-central-1"); err != nil {
		t.Fatalf("set residency pin: %v", err)
	}
	// Two invoices: one paid, one open.
	start := time.Now().Add(-time.Hour)
	end := time.Now()
	for _, status := range []string{billing.InvoicePaid, billing.InvoiceOpen} {
		inv, err := env.DB.IssueInvoice(ctx, paid.ID, store.Invoice{
			PeriodStart: start, PeriodEnd: end,
			AmountPaise: 100_00, Currency: "INR", Status: status,
		})
		if err != nil {
			t.Fatalf("issue invoice %s: %v", status, err)
		}
		if inv.Number == "" {
			t.Fatalf("invoice %s has no number", status)
		}
	}

	report, err := env.DB.CostReport(ctx)
	if err != nil {
		t.Fatalf("cost report: %v", err)
	}

	// Exactly one tenant is listed: the paid one. The trial is not revenue.
	if len(report.Tenants) != 1 {
		t.Fatalf("tenants = %d, want 1 (the trial is excluded): %+v", len(report.Tenants), report.Tenants)
	}
	lt := report.Tenants[0]
	if lt.TenantID != paid.ID || lt.Plan != "team" || lt.DunningState != "grace" {
		t.Errorf("tenant row = %+v, want the paid tenant on team in grace", lt)
	}
	if lt.Residency != "eu-central-1" {
		t.Errorf("residency = %q, want the pin eu-central-1", lt.Residency)
	}

	// The ledger has two status buckets: paid and open, one invoice each,
	// 10000 paise each.
	var paidAmt, openAmt int64
	for _, a := range report.Invoices {
		switch a.Status {
		case billing.InvoicePaid:
			paidAmt = a.AmountPaise
			if a.Count != 1 {
				t.Errorf("paid bucket count = %d, want 1", a.Count)
			}
		case billing.InvoiceOpen:
			openAmt = a.AmountPaise
			if a.Count != 1 {
				t.Errorf("open bucket count = %d, want 1", a.Count)
			}
		default:
			t.Errorf("unexpected status bucket %q", a.Status)
		}
	}
	if paidAmt != 100_00 || openAmt != 100_00 {
		t.Errorf("amounts = %d paid / %d open, want 10000 / 10000", paidAmt, openAmt)
	}

	// An enterprise row, priced per contract, is listed (it is a customer)
	// but carries no list-price MRR of its own.
	ent := env.NewTenant(t, "cost-enterprise")
	if err := env.DB.SetBillingState(ctx, ent.ID, store.BillingState{
		Plan: "enterprise", Cycle: "yearly", SeatLimit: 200,
	}); err != nil {
		t.Fatalf("set enterprise: %v", err)
	}
	if _, err := env.DB.CostReport(ctx); err != nil {
		t.Fatalf("cost report with an enterprise row: %v", err)
	}
	// And the handler-side arithmetic: MonthlyTotal refuses the enterprise
	// plan with ErrCustomPlan, which is the reason it is counted, not summed.
	if _, err := billing.MonthlyTotal("enterprise", "yearly", 200); err == nil {
		t.Error("MonthlyTotal(enterprise) = no error, want ErrCustomPlan")
	}
}

func TestCostReportExcludesCancelledWorkspaces(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	cancelled := env.NewTenant(t, "cost-cancelled")
	if err := env.DB.SetBillingState(ctx, cancelled.ID, store.BillingState{
		Plan: "cancelled", Cycle: "monthly", SeatLimit: 10,
	}); err != nil {
		t.Fatalf("set cancelled: %v", err)
	}
	report, err := env.DB.CostReport(ctx)
	if err != nil {
		t.Fatalf("cost report: %v", err)
	}
	for _, ct := range report.Tenants {
		if ct.TenantID == cancelled.ID {
			t.Errorf("a cancelled workspace is listed: %+v", ct)
		}
	}
}
