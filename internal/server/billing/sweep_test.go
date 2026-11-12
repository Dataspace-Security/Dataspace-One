package billing_test

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// The sweep is Transition (proven without a database in transition_test.go)
// applied to the rows that are due, plus the ledger entries each outcome
// calls for. These prove the second half against Postgres.

func TestSweepRollsRenewsSwitchesAndCancels(t *testing.T) {
	// Isolated: the sweep's "how many moved" is a count across every tenant
	// in the database, and the shared one carries whatever earlier tests
	// left due.
	env := storetest.NewIsolatedEnv(t, "billing-sweep")
	ctx := context.Background()
	log := slog.New(slog.DiscardHandler)
	periodEnd := time.Date(2026, time.October, 31, 0, 0, 0, 0, time.UTC)
	now := periodEnd.Add(2 * time.Hour)

	renew := env.NewTenant(t, "renew")
	switchTo := env.NewTenant(t, "switch")
	cancel := env.NewTenant(t, "cancel")
	early := env.NewTenant(t, "early")

	set := func(tenant store.Tenant, mutate func(*store.BillingState)) {
		t.Helper()
		s, err := env.DB.BillingState(ctx, tenant.ID)
		if err != nil {
			t.Fatal(err)
		}
		s.Plan, s.Cycle, s.SeatLimit = billing.PlanTeam, billing.CycleMonthly, 40
		end := periodEnd
		s.PeriodEndsAt = &end
		mutate(&s)
		if err := env.DB.SetBillingState(ctx, tenant.ID, s); err != nil {
			t.Fatal(err)
		}
	}
	set(renew, func(*store.BillingState) {})
	set(switchTo, func(s *store.BillingState) { p := billing.PlanStarter; s.PendingPlan = &p })
	set(cancel, func(s *store.BillingState) { s.CancelAtPeriodEnd = true })
	set(early, func(s *store.BillingState) { later := periodEnd.AddDate(0, 0, 7); s.PeriodEndsAt = &later })

	moved, err := billing.SweepOnce(ctx, env.DB, log, billing.Manual{}, nil, now)
	if err != nil {
		t.Fatal(err)
	}
	if moved != 3 {
		t.Errorf("moved %d tenants, want 3", moved)
	}

	// Renewed: same plan, period rolled from the boundary, one invoice owed
	// for the new month at 40 seats.
	s, _ := env.DB.BillingState(ctx, renew.ID)
	if s.Plan != billing.PlanTeam || s.PeriodEndsAt == nil || !s.PeriodEndsAt.Equal(periodEnd.AddDate(0, 1, 0)) {
		t.Errorf("renewed state = %+v", s)
	}
	invoices, _ := env.DB.ListInvoices(ctx, renew.ID)
	if len(invoices) != 1 || invoices[0].AmountPaise != 40*110_00 || invoices[0].Status != billing.InvoiceOpen ||
		!invoices[0].PeriodStart.Equal(periodEnd) {
		t.Errorf("renewal invoice = %+v", invoices)
	}
	if changes, _ := env.DB.ListPlanChanges(ctx, renew.ID); len(changes) != 0 {
		t.Errorf("a renewal recorded %d plan changes", len(changes))
	}

	// Switched: the pending plan took effect, was recorded, and the new
	// month is invoiced at the new plan's rate.
	s, _ = env.DB.BillingState(ctx, switchTo.ID)
	if s.Plan != billing.PlanStarter || s.PendingPlan != nil {
		t.Errorf("switched state = %+v", s)
	}
	changes, _ := env.DB.ListPlanChanges(ctx, switchTo.ID)
	if len(changes) != 1 || changes[0].FromPlan != billing.PlanTeam || changes[0].ToPlan != billing.PlanStarter || changes[0].Actor != "system" {
		t.Errorf("switch history = %+v", changes)
	}
	invoices, _ = env.DB.ListInvoices(ctx, switchTo.ID)
	if len(invoices) != 1 || invoices[0].AmountPaise != 40*60_00 {
		t.Errorf("post-switch invoice = %+v", invoices)
	}

	// Cancelled: no period, no invoice, the change recorded.
	s, _ = env.DB.BillingState(ctx, cancel.ID)
	if s.Plan != billing.PlanCancelled || s.PeriodEndsAt != nil || s.CancelAtPeriodEnd {
		t.Errorf("cancelled state = %+v", s)
	}
	if invoices, _ := env.DB.ListInvoices(ctx, cancel.ID); len(invoices) != 0 {
		t.Errorf("a cancellation was invoiced: %+v", invoices)
	}
	if changes, _ := env.DB.ListPlanChanges(ctx, cancel.ID); len(changes) != 1 || changes[0].ToPlan != billing.PlanCancelled {
		t.Errorf("cancel history = %+v", changes)
	}

	// Not due: untouched.
	s, _ = env.DB.BillingState(ctx, early.ID)
	if !s.PeriodEndsAt.Equal(periodEnd.AddDate(0, 0, 7)) {
		t.Errorf("a tenant not yet due was moved: %+v", s)
	}

	// A second pass finds nothing: the sweep is idempotent between periods.
	if again, _ := billing.SweepOnce(ctx, env.DB, log, billing.Manual{}, nil, now); again != 0 {
		t.Errorf("second pass moved %d tenants", again)
	}
}
