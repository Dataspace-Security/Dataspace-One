package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Billing: the plan columns on tenants, the invoice ledger, what prints on
// an invoice, and the history of plan changes. The catalogue and the
// arithmetic are internal/server/billing's; this file only moves rows.

// BillingState is the subscription as the tenants row holds it.
type BillingState struct {
	TenantID          uuid.UUID
	Region            string
	Plan              string
	Cycle             string
	TrialEndsAt       *time.Time
	SeatLimit         int
	PendingPlan       *string
	PeriodEndsAt      *time.Time
	CancelAtPeriodEnd bool
	// The dunning record a provider webhook writes (0087): the state the
	// machine last computed, and when it computed it. 'current' with a nil
	// timestamp is the default: no provider has spoken for this tenant, and
	// the console computes its live figure from PaymentFailedAt, not from
	// this record. Read under the tenant's own RLS alongside the columns
	// above; written only by the system-scoped SetDunningState.
	DunningState   string
	DunningStateAt *time.Time
	// PaymentFailedAt is the account dunning clock (0056) the machine reads.
	PaymentFailedAt *time.Time
	// DataResidency is the tenant's data-residency pin (0088): the region its
	// objects may live in. The empty string is "no pin", which the storage
	// router answers with the deployment's home region -- the state every
	// tenant is in until a superadmin sets one.
	DataResidency string
	// CustomPrices is the workspace's negotiated price sheet (0089), the raw
	// JSON billing.ParseCustomPrices reads; "{}" for list prices. Read-only
	// here: SetBillingState never writes it, only the platform operator does.
	CustomPrices []byte
}

// BillingState reads the tenant's own row. Under the tenant_self policy on
// tenants, the where clause is belt and braces: RLS already hides every
// other row.
func (db *DB) BillingState(ctx context.Context, tenantID uuid.UUID) (BillingState, error) {
	var s BillingState
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, region, plan, billing_cycle, trial_ends_at, seat_limit,
			       pending_plan, period_ends_at, cancel_at_period_end,
			       dunning_state, dunning_state_at, payment_failed_at,
			       coalesce(data_residency, ''), custom_prices
			from tenants where id = $1`, tenantID).
			Scan(&s.TenantID, &s.Region, &s.Plan, &s.Cycle, &s.TrialEndsAt, &s.SeatLimit,
				&s.PendingPlan, &s.PeriodEndsAt, &s.CancelAtPeriodEnd,
				&s.DunningState, &s.DunningStateAt, &s.PaymentFailedAt,
				&s.DataResidency, &s.CustomPrices)
	})
	if err != nil {
		return BillingState{}, fmt.Errorf("store: billing state: %w", err)
	}
	return s, nil
}

// SetBillingState writes the subscription columns wholesale. Region and the
// trial end are deliberately not among them: the region is fixed for the
// life of a workspace, and a trial's end is set when the workspace is made,
// not by anything on the billing page.
// SetBillingStateTx applies the state inside a transaction the caller holds,
// so the change and the audit row that records it commit together.
// SetBillingState is the one-transaction form.
func (db *DB) SetBillingStateTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, s BillingState) error {
	if s.SeatLimit < 0 {
		return fmt.Errorf("store: negative seat limit %d", s.SeatLimit)
	}
	tag, err := tx.Exec(ctx, `
		update tenants
		set plan = $2, billing_cycle = $3, seat_limit = $4,
		    pending_plan = $5, period_ends_at = $6, cancel_at_period_end = $7
		where id = $1`,
		tenantID, s.Plan, s.Cycle, s.SeatLimit, s.PendingPlan, s.PeriodEndsAt, s.CancelAtPeriodEnd)
	if err != nil {
		return fmt.Errorf("store: set billing state: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (db *DB) SetBillingState(ctx context.Context, tenantID uuid.UUID, s BillingState) error {
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return db.SetBillingStateTx(ctx, tx, tenantID, s)
	})
}

// SeatsInUse counts the devices occupying a seat: every enrolled device
// that has not been retired. A quarantined device still holds its seat --
// it is still a machine this workspace is responsible for -- and a retired
// one has given it back, which is the whole point of retiring it.
func (db *DB) SeatsInUse(ctx context.Context, tenantID uuid.UUID) (int, error) {
	var n int
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select count(*) from devices where tenant_id = $1 and retired_at is null`, tenantID).Scan(&n)
	})
	if err != nil {
		return 0, fmt.Errorf("store: seats in use: %w", err)
	}
	return n, nil
}

// DueBillingTenants lists the workspaces whose period has ended, for the
// sweep in internal/server/billing. System-scoped, the same reasoning
// EscalationContacts gives: the sweep has no tenant context of its own, and
// this is the one query that has to look across all of them. It returns ids
// only; everything the sweep then does runs under each tenant's own RLS.
func (db *DB) DueBillingTenants(ctx context.Context, now time.Time) ([]uuid.UUID, error) {
	var ids []uuid.UUID
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id from tenants
			where period_ends_at is not null and period_ends_at <= $1
			  and plan <> 'cancelled' and deleted_at is null
			order by period_ends_at`, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			ids = append(ids, id)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: due billing tenants: %w", err)
	}
	return ids, nil
}

// Invoice is one row of the ledger.
type Invoice struct {
	ID          uuid.UUID
	TenantID    uuid.UUID
	Number      string
	PeriodStart time.Time
	PeriodEnd   time.Time
	// Reference is the provider's own identifier for the collection of this
	// invoice (0087), empty until a provider that has one answers. The
	// webhook ingress resolves its events against it, which is why it rides
	// on the row rather than on a side table: the invoice is what the
	// processor was paid for, and the number that names it is its own.
	Reference   string
	Seats       int
	AmountPaise int64
	Currency    string
	Status      string
	PDFURL      *string
	CreatedAt   time.Time
}

// IssueInvoice appends to the ledger and assigns the number.
//
// Numbers are INV-<year>-<nnnn>, counting per tenant per year. The count is
// taken under a lock on the tenant's own row so two invoices issued in the
// same instant -- a renewal sweep and an owner upgrading at the same moment
// -- cannot both become INV-2026-0007; the second waits, counts again, and
// becomes 0008. The unique constraint on (tenant_id, number) is the
// backstop if that reasoning is ever wrong.
func (db *DB) IssueInvoice(ctx context.Context, tenantID uuid.UUID, inv Invoice) (Invoice, error) {
	if !inv.PeriodEnd.After(inv.PeriodStart) {
		return Invoice{}, errors.New("store: invoice period must end after it starts")
	}
	if inv.AmountPaise < 0 || inv.Seats < 0 {
		return Invoice{}, errors.New("store: invoice amount and seats must not be negative")
	}
	if inv.Currency == "" {
		inv.Currency = "INR"
	}
	if inv.CreatedAt.IsZero() {
		inv.CreatedAt = time.Now()
	}
	inv.ID = NewID()
	inv.TenantID = tenantID
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select 1 from tenants where id = $1 for update`, tenantID); err != nil {
			return err
		}
		year := inv.CreatedAt.UTC().Year()
		var n int
		if err := tx.QueryRow(ctx, `
			select count(*) from invoices
			where tenant_id = $1 and number like $2`,
			tenantID, fmt.Sprintf("INV-%d-%%", year)).Scan(&n); err != nil {
			return err
		}
		inv.Number = fmt.Sprintf("INV-%d-%04d", year, n+1)
		_, err := tx.Exec(ctx, `
			insert into invoices
			    (id, tenant_id, number, period_start, period_end, seats,
			     amount_paise, currency, status, reference, pdf_url, created_at)
			values ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			inv.ID, tenantID, inv.Number, inv.PeriodStart, inv.PeriodEnd, inv.Seats,
			inv.AmountPaise, inv.Currency, inv.Status, inv.Reference, inv.PDFURL, inv.CreatedAt)
		return err
	})
	if err != nil {
		return Invoice{}, fmt.Errorf("store: issue invoice: %w", err)
	}
	return inv, nil
}

// ListInvoices returns the ledger, newest first.
func (db *DB) ListInvoices(ctx context.Context, tenantID uuid.UUID) ([]Invoice, error) {
	var out []Invoice
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, number, period_start, period_end, seats,
			       amount_paise, currency, status, reference, pdf_url, created_at
			from invoices where tenant_id = $1
			order by created_at desc, number desc`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var inv Invoice
			if err := rows.Scan(&inv.ID, &inv.TenantID, &inv.Number, &inv.PeriodStart, &inv.PeriodEnd,
				&inv.Seats, &inv.AmountPaise, &inv.Currency, &inv.Status, &inv.Reference,
				&inv.PDFURL, &inv.CreatedAt); err != nil {
				return err
			}
			out = append(out, inv)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list invoices: %w", err)
	}
	return out, nil
}

// BillingDetails is what prints on an invoice and how the tenant pays.
type BillingDetails struct {
	LegalName         string
	GSTIN             string
	InvoiceEmail      string
	PONumber          string
	PaymentMethodKind string // card | invoice | none
	CardLast4         *string
	CardExpiry        *string
	UpdatedAt         *time.Time
}

// BillingDetails reads the tenant's row, or an empty one with the method
// 'none' when nothing has been saved: an unset form, not an error.
func (db *DB) BillingDetails(ctx context.Context, tenantID uuid.UUID) (BillingDetails, error) {
	d := BillingDetails{PaymentMethodKind: "none"}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `
			select legal_name, gstin, invoice_email, po_number, payment_method_kind,
			       card_last4, card_expiry, updated_at
			from billing_details where tenant_id = $1`, tenantID).
			Scan(&d.LegalName, &d.GSTIN, &d.InvoiceEmail, &d.PONumber, &d.PaymentMethodKind,
				&d.CardLast4, &d.CardExpiry, &d.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return BillingDetails{}, fmt.Errorf("store: billing details: %w", err)
	}
	return d, nil
}

// SetBillingDetails upserts the row. The card columns are written as given
// and, with no provider to tokenise a card, the API layer only ever passes
// nil for them today.
// SetBillingDetailsTx writes the details inside a transaction the caller
// holds, so the change and its audit row commit together. SetBillingDetails is
// the one-transaction form.
func (db *DB) SetBillingDetailsTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, d BillingDetails) (BillingDetails, error) {
	if err := validateBillingDetails(d); err != nil {
		return BillingDetails{}, err
	}
	d.LegalName = strings.TrimSpace(d.LegalName)
	d.GSTIN = strings.ToUpper(strings.TrimSpace(d.GSTIN))
	d.InvoiceEmail = strings.TrimSpace(d.InvoiceEmail)
	d.PONumber = strings.TrimSpace(d.PONumber)
	now := time.Now()
	d.UpdatedAt = &now
	if _, err := tx.Exec(ctx, `
		insert into billing_details
		    (tenant_id, legal_name, gstin, invoice_email, po_number,
		     payment_method_kind, card_last4, card_expiry, updated_at)
		values ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		on conflict (tenant_id) do update set
		    legal_name = excluded.legal_name, gstin = excluded.gstin,
		    invoice_email = excluded.invoice_email, po_number = excluded.po_number,
		    payment_method_kind = excluded.payment_method_kind,
		    card_last4 = excluded.card_last4, card_expiry = excluded.card_expiry,
		    updated_at = excluded.updated_at`,
		tenantID, d.LegalName, d.GSTIN, d.InvoiceEmail, d.PONumber,
		d.PaymentMethodKind, d.CardLast4, d.CardExpiry, now); err != nil {
		return BillingDetails{}, fmt.Errorf("store: set billing details: %w", err)
	}
	return d, nil
}

// validateBillingDetails is the write-time check on the payment method kind:
// the only kind this build can record. The two write paths (this method and
// SetBillingDetailsTx) share it so a new kind is refused in both places.
func validateBillingDetails(d BillingDetails) error {
	switch d.PaymentMethodKind {
	case "card", "invoice", "none":
		return nil
	}
	return fmt.Errorf("store: unknown payment method kind %q", d.PaymentMethodKind)
}

func (db *DB) SetBillingDetails(ctx context.Context, tenantID uuid.UUID, d BillingDetails) (BillingDetails, error) {
	var out BillingDetails
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = db.SetBillingDetailsTx(ctx, tx, tenantID, d)
		return err
	})
	if err != nil {
		return BillingDetails{}, err
	}
	return out, nil
}

// PlanChange is one move between plans, as it took effect.
type PlanChange struct {
	ID          uuid.UUID
	TenantID    uuid.UUID
	FromPlan    string
	ToPlan      string
	EffectiveAt time.Time
	Actor       string
	Reason      string
}

// RecordPlanChange appends to the history.
// RecordPlanChangeTx appends the history row inside a transaction the caller
// holds. RecordPlanChange is the one-transaction form.
func (db *DB) RecordPlanChangeTx(ctx context.Context, tx pgx.Tx, pc PlanChange) (PlanChange, error) {
	pc.ID = NewID()
	if pc.Actor == "" {
		pc.Actor = "system"
	}
	if pc.EffectiveAt.IsZero() {
		pc.EffectiveAt = time.Now()
	}
	if _, err := tx.Exec(ctx, `
		insert into plan_changes (id, tenant_id, from_plan, to_plan, effective_at, actor, reason)
		values ($1, $2, $3, $4, $5, $6, $7)`,
		pc.ID, pc.TenantID, pc.FromPlan, pc.ToPlan, pc.EffectiveAt, pc.Actor, pc.Reason); err != nil {
		return PlanChange{}, fmt.Errorf("store: record plan change: %w", err)
	}
	return pc, nil
}

func (db *DB) RecordPlanChange(ctx context.Context, tenantID uuid.UUID, pc PlanChange) (PlanChange, error) {
	pc.TenantID = tenantID
	var out PlanChange
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		out, err = db.RecordPlanChangeTx(ctx, tx, pc)
		return err
	})
	if err != nil {
		return PlanChange{}, err
	}
	return out, nil
}

// ListPlanChanges returns the history, newest first.
func (db *DB) ListPlanChanges(ctx context.Context, tenantID uuid.UUID) ([]PlanChange, error) {
	var out []PlanChange
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, tenant_id, from_plan, to_plan, effective_at, actor, reason
			from plan_changes where tenant_id = $1
			order by effective_at desc`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var pc PlanChange
			if err := rows.Scan(&pc.ID, &pc.TenantID, &pc.FromPlan, &pc.ToPlan,
				&pc.EffectiveAt, &pc.Actor, &pc.Reason); err != nil {
				return err
			}
			out = append(out, pc)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: list plan changes: %w", err)
	}
	return out, nil
}
