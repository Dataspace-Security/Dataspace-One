package billing

import (
	"context"
	"errors"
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

// Metering is what one period-end pass needs to also build the metered
// add-on invoice, beside the seat invoice. It is functions, not values,
// because the two things they load are live deployment state a superadmin
// edits between passes -- the price sheet and the kill set -- and a value
// captured at startup goes stale on the first edit. Prices is the live
// sheet, nil for the compiled-in placeholder (CataloguePrices); Kills is
// the platform kill switch, nil for none. The whole struct is nil on a
// deployment that bills seats only, and the sweep is exactly what it was
// before the metered item landed.
type Metering struct {
	Prices func(ctx context.Context) PriceSource
	Kills  func(ctx context.Context) KillSet
}

// RunPeriodSweep applies Transition to every workspace whose period has
// ended, until ctx ends. metering is nil on a deployment that bills seats
// only, where the pass is byte-for-byte what it was before the metered
// add-on invoice existed. Safe on every replica for the same reason the
// quarantine sweep is: the work per tenant is one read and one write under
// that tenant's own row, and a second replica arriving after the first
// finds nothing due.
func RunPeriodSweep(ctx context.Context, db *store.DB, log *slog.Logger, provider Provider, metering *Metering) {
	if log == nil {
		log = slog.Default()
	}
	if provider == nil {
		provider = Manual{}
	}
	ticker := time.NewTicker(SweepInterval)
	defer ticker.Stop()

	sweep := func() {
		n, err := SweepOnce(ctx, db, log, provider, metering, time.Now())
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
func SweepOnce(ctx context.Context, db *store.DB, log *slog.Logger, provider Provider, metering *Metering, now time.Time) (int, error) {
	due, err := db.DueBillingTenants(ctx, now)
	if err != nil {
		return 0, err
	}
	moved := 0
	for _, id := range due {
		if err := rollTenant(ctx, db, log, provider, metering, id, now); err != nil {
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
func rollTenant(ctx context.Context, db *store.DB, log *slog.Logger, provider Provider, metering *Metering, tenantID uuid.UUID, now time.Time) error {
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
	if err != nil {
		return err
	}

	// The metered add-on beside the seat invoice: one line per paid feature
	// the tenant's endpoints ran this period, built the way the usage page
	// meters. ErrNoMetering is the honest "nothing to invoice" -- a tenant
	// that bought no product add-on -- and is not a failure of the pass.
	// The seat invoice above is already recorded, which is the order a
	// reconciliation reads: seats are the subscription, the metered lines
	// are the usage on top of it.
	if metering != nil {
		if _, err := IssueMeteredInvoicePass(ctx, db, log, provider, metering, tenantID, *cur.PeriodEndsAt, *next.PeriodEndsAt, now); err != nil && !errors.Is(err, ErrNoMetering) {
			return err
		}
	}
	return nil
}

// IssuePeriodInvoice records one period's charge for seats on a plan and
// asks the provider to collect it. ok is false, with no error, when the
// plan has no list price. Shared by the sweep (renewals) and the API
// (an upgrade applying now).
func IssuePeriodInvoice(ctx context.Context, db *store.DB, provider Provider, tenantID uuid.UUID,
	plan, cycle string, seats int, periodStart, periodEnd, now time.Time) (store.Invoice, error) {
	// A negotiated per-device price (0089) replaces the list price for this
	// workspace; it also prices an Enterprise workspace, which has no list price.
	custom, err := tenantCustomPrices(ctx, db, tenantID)
	if err != nil {
		return store.Invoice{}, err
	}
	monthly, err := MonthlyTotalWith(plan, cycle, seats, custom)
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
		AmountPaise: amount, Currency: "INR", Status: receipt.Status,
		// The provider's own identifier for the collection: empty on the
		// manual provider (nothing was collected, so nothing has a number),
		// the dry-run's reference on a simulated one, the charge id a real
		// gateway hands back. The webhook ingress resolves events against it.
		Reference: receipt.Reference, CreatedAt: now,
	})
}

// tenantCustomPrices loads a workspace's negotiated price sheet. A sheet that
// cannot be read fails the invoice rather than billing list price: charging
// the wrong amount silently is worse than a pass that retries.
func tenantCustomPrices(ctx context.Context, db *store.DB, tenantID uuid.UUID) (CustomPrices, error) {
	raw, err := db.TenantCustomPrices(ctx, tenantID)
	if err != nil {
		return CustomPrices{}, fmt.Errorf("billing: %w", err)
	}
	c, err := ParseCustomPrices(raw)
	if err != nil {
		return CustomPrices{}, fmt.Errorf("billing: tenant %s: %w", tenantID, err)
	}
	return c, nil
}
