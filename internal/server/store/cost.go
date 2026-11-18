package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Cost monitoring (Stage 6): the operator's spend read. The MRR is derived
// from the live subscription rows, the ledger is the invoice totals by
// status, and the dunning distribution is the tenants row's dunning_state
// (0087). What the operator asks -- "what am I owed, what have I collected,
// and which tenants are in which dunning state" -- is answered from the
// rows that already exist; no new table is added, the same split 0087 makes
// between the dunning column and the dunning machine that reads it.
//
// The read is system-scoped for the reason DueBillingTenants gives: a cost
// report has no tenant of its own and looks across all of them. Trial and
// cancelled workspaces are excluded from the subscription list -- they are
// not revenue -- and enterprise rows, which are priced per contract rather
// than off the list price, are listed but carry no MRR of their own.

// CostTenant is one live, paid-plan workspace the MRR is computed from.
type CostTenant struct {
	TenantID     uuid.UUID
	Plan         string
	Cycle        string
	SeatLimit    int
	DunningState string // 'current' when the row has no dunning record yet
	// Residency is the tenant's data-residency pin (0088), "" for none.
	// It rides here so a spend row and a residency row are one read, and
	// the operator can see at a glance which revenue is contractually
	// pinned to which region.
	Residency string
	// CustomPrices is the workspace's negotiated price sheet (0089), so the
	// MRR is what it is actually charged rather than the list price.
	CustomPrices []byte
}

// InvoiceAggregate is one status bucket of the whole ledger: how many
// invoices and how much (paise, INR) it carries.
type InvoiceAggregate struct {
	Status      string
	Count       int
	AmountPaise int64
}

// CostReport is the platform's cost-and-spend snapshot.
type CostReport struct {
	// Tenants are the live workspaces on a priced or custom plan -- what
	// the MRR and the dunning distribution are computed from.
	Tenants []CostTenant
	// Invoices is the ledger aggregated by status, so collected versus
	// owed is a glance rather than a scan.
	Invoices []InvoiceAggregate
}

// CostReport reads the operator's spend view: the paid-plan tenants, their
// dunning states, and the invoice ledger by status. System-scoped, for the
// reason this file's top comment gives.
func (db *DB) CostReport(ctx context.Context) (CostReport, error) {
	var out CostReport
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, plan, billing_cycle, seat_limit,
			       coalesce(dunning_state, 'current'),
			       coalesce(data_residency, ''), custom_prices
			from tenants
			where deleted_at is null
			  and plan not in ('trial', 'cancelled')
			order by plan, slug`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t CostTenant
			if err := rows.Scan(&t.TenantID, &t.Plan, &t.Cycle, &t.SeatLimit,
				&t.DunningState, &t.Residency, &t.CustomPrices); err != nil {
				return err
			}
			out.Tenants = append(out.Tenants, t)
		}
		if err := rows.Err(); err != nil {
			return err
		}

		irows, err := tx.Query(ctx, `
			select status, count(*), coalesce(sum(amount_paise), 0)
			from invoices
			group by status
			order by status`)
		if err != nil {
			return err
		}
		defer irows.Close()
		for irows.Next() {
			var a InvoiceAggregate
			if err := irows.Scan(&a.Status, &a.Count, &a.AmountPaise); err != nil {
				return err
			}
			out.Invoices = append(out.Invoices, a)
		}
		return irows.Err()
	})
	if err != nil {
		return CostReport{}, fmt.Errorf("store: cost report: %w", err)
	}
	return out, nil
}
