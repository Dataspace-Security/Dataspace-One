package billing

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// SweepInterval is how often period ends are looked for. An hour: a period
// ends on a day boundary, nobody is waiting on the minute, and a sweep that
// runs an hour late rolls the period from the boundary, not from when it
// noticed (see NextPeriodEnd).
const SweepInterval = time.Hour

// RunPeriodSweep applies Transition to every workspace whose period has
// ended, until ctx ends. Safe on every replica for the same reason the
// quarantine sweep is: the work per tenant is one read and one write under
// that tenant's own row, and a second replica arriving after the first
// finds nothing due.
func RunPeriodSweep(ctx context.Context, db *store.DB, log *slog.Logger, provider Provider) {
	if log == nil {
		log = slog.Default()
	}
	if provider == nil {
		provider = Manual{}
	}
	ticker := time.NewTicker(SweepInterval)
	defer ticker.Stop()

	sweep := func() {
		n, err := SweepOnce(ctx, db, log, provider, time.Now())
		if err != nil {
			log.Warn("billing period sweep failed", "err", err)
		} else if n > 0 {
			log.Info("billing periods rolled", "tenants", n)
		}
	}
	sweep()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			sweep()
		}
	}
}

// SweepOnce is one pass, returning how many workspaces moved. Exported so a
// test can drive it with a clock of its choosing.
func SweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, provider Provider, now time.Time) (int, error) {
	due, err := db.DueBillingTenants(ctx, now)
	if err != nil {
		return 0, err
	}
	moved := 0
	for _, id := range due {
		if err := rollTenant(ctx, db, provider, id, now); err != nil {
			// One tenant's failure must not stop the rest from renewing.
			// Logged, and the tenant stays due, so the next pass retries it.
			log.Warn("billing period not rolled", "tenant", id, "err", err)
			continue
		}
		moved++
	}
	return moved, nil
}

// rollTenant is Transition applied to one row, plus the ledger entries the
// outcome calls for.
func rollTenant(ctx context.Context, db *store.DB, provider Provider, tenantID uuid.UUID, now time.Time) error {
	cur, err := db.BillingState(ctx, tenantID)
	if err != nil {
		return err
	}
	next, outcome := Transition(State{
		Plan: cur.Plan, Cycle: cur.Cycle, PendingPlan: cur.PendingPlan,
		PeriodEndsAt: cur.PeriodEndsAt, CancelAtPeriodEnd: cur.CancelAtPeriodEnd,
	}, now)
	if outcome == OutcomeNone {
		return nil
	}

	updated := cur
	updated.Plan = next.Plan
	updated.PendingPlan = next.PendingPlan
	updated.PeriodEndsAt = next.PeriodEndsAt
	updated.CancelAtPeriodEnd = next.CancelAtPeriodEnd
	if err := db.SetBillingState(ctx, tenantID, updated); err != nil {
		return err
	}

	if outcome == OutcomeSwitched || outcome == OutcomeCancelled {
		if _, err := db.RecordPlanChange(ctx, tenantID, store.PlanChange{
			FromPlan: cur.Plan, ToPlan: next.Plan, EffectiveAt: *cur.PeriodEndsAt,
			Actor: "system", Reason: "period end",
		}); err != nil {
			return err
		}
	}
	if outcome == OutcomeCancelled {
		return nil
	}

	// A new period on a priced plan is a new invoice. Enterprise is priced
	// per contract, so nothing is issued for it here: that invoice is
	// finance's, not this ledger's, until a contract price has a column.
	_, err = IssuePeriodInvoice(ctx, db, provider, tenantID, next.Plan, cur.Cycle,
		cur.SeatLimit, *cur.PeriodEndsAt, *next.PeriodEndsAt, now)
	return err
}

// IssuePeriodInvoice records one period's charge for seats on a plan and
// asks the provider to collect it. ok is false, with no error, when the
// plan has no list price. Shared by the sweep (renewals) and the API
// (an upgrade applying now).
func IssuePeriodInvoice(ctx context.Context, db *store.DB, provider Provider, tenantID uuid.UUID,
	plan, cycle string, seats int, periodStart, periodEnd, now time.Time) (store.Invoice, error) {
	monthly, err := MonthlyTotal(plan, cycle, seats)
	if err != nil {
		if err == ErrCustomPlan {
			return store.Invoice{}, nil
		}
		return store.Invoice{}, err
	}
	amount := monthly * int64(PeriodMonths(cycle))
	receipt, err := provider.Charge(ctx, Charge{
		TenantID: tenantID, AmountPaise: amount, Currency: "INR",
		Description: fmt.Sprintf("%s, %s, %d seats", plan, cycle, seats),
	})
	if err != nil {
		return store.Invoice{}, fmt.Errorf("billing: %s provider: %w", provider.Name(), err)
	}
	return db.IssueInvoice(ctx, tenantID, store.Invoice{
		PeriodStart: periodStart, PeriodEnd: periodEnd, Seats: seats,
		AmountPaise: amount, Currency: "INR", Status: receipt.Status, CreatedAt: now,
	})
}
