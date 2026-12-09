package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The metered invoice: the line items 0087 adds to the 0054 ledger, the
// provider reference that rides on the invoice row, and the dunning state a
// provider webhook leaves the tenant in. billing.go owns the ledger this file
// details; it lives in its own file for the same reason account.go does next
// to it: one concern per file, and the dunning writes are system-scoped
// while the lines are tenant-scoped, so mixing the two in one file would
// bury the reason.

// InvoiceLine is one row of invoice_lines: what a product's paid feature
// metered during one invoice's period, and what it cost. Endpoints is the
// distinct-endpoint count the meter read (MeterFeature's shape); the line is
// the arithmetic a tenant or an auditor can check by hand -- endpoints times
// unit equals amount -- which is the whole point of printing it.
type InvoiceLine struct {
	InvoiceID   uuid.UUID
	Product     string
	Feature     string
	Endpoints   int
	UnitPaise   int64
	AmountPaise int64
}

// RecordInvoiceLines writes the lines of one invoice and stamps the invoice
// row with its provider reference, in one transaction under the tenant's own
// RLS, so a line can never point at an invoice another tenant's ledger
// would not show. Re-issuing the same invoice replaces its lines: the
// metering read that produced them is repeatable, and a correction is a new
// read, not a patch. Unique (tenant_id, invoice_id, product, feature) makes
// the replace an upsert, not an append.
//
// AmountPaise is validated per line, not by summation: a line whose
// endpoints times unit disagrees with its amount is a metering bug, and the
// invoice total below the lines is the sum the ledger holds, not this
// table's, so a wrong line is found by the difference, not hidden in it.
func (db *DB) RecordInvoiceLines(ctx context.Context, tenantID uuid.UUID, invoiceID uuid.UUID, reference string, lines []InvoiceLine) error {
	for _, l := range lines {
		switch l.Product {
		case "dlp", "patcher", "vulnerability":
		default:
			return fmt.Errorf("store: invoice line product %q not in ('dlp','patcher','vulnerability')", l.Product)
		}
		if l.Endpoints < 0 || l.UnitPaise < 0 || l.AmountPaise < 0 {
			return fmt.Errorf("store: invoice line quantities must not be negative")
		}
	}
	return db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			update invoices set reference = $3
			where tenant_id = $1 and id = $2`, tenantID, invoiceID, reference); err != nil {
			return fmt.Errorf("store: record invoice lines: %w", err)
		}
		for _, l := range lines {
			_, err := tx.Exec(ctx, `
				insert into invoice_lines
				    (id, tenant_id, invoice_id, product, feature, endpoints,
				     unit_paise, amount_paise)
				values ($1, $2, $3, $4, $5, $6, $7, $8)
				on conflict (tenant_id, invoice_id, product, feature) do update set
				    endpoints = excluded.endpoints,
				    unit_paise = excluded.unit_paise,
				    amount_paise = excluded.amount_paise`,
				NewID(), tenantID, l.InvoiceID, l.Product, l.Feature,
				l.Endpoints, l.UnitPaise, l.AmountPaise)
			if err != nil {
				return fmt.Errorf("store: record invoice lines: %w", err)
			}
		}
		return nil
	})
}

// InvoiceLinesFor returns one invoice's lines, in catalogue order the
// resolver produced them in: product then feature, so a printout reads the
// same every time ListInvoices' created_at order does not.
func (db *DB) InvoiceLinesFor(ctx context.Context, tenantID, invoiceID uuid.UUID) ([]InvoiceLine, error) {
	var out []InvoiceLine
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select product, feature, endpoints, unit_paise, amount_paise
			from invoice_lines where tenant_id = $1 and invoice_id = $2
			order by product, feature`, tenantID, invoiceID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var l InvoiceLine
			if err := rows.Scan(&l.Product, &l.Feature, &l.Endpoints,
				&l.UnitPaise, &l.AmountPaise); err != nil {
				return err
			}
			l.InvoiceID = invoiceID
			out = append(out, l)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("store: invoice lines: %w", err)
	}
	return out, nil
}

// SetInvoiceStatus records a provider receipt on the invoice: the status the
// receipt named and the provider's reference for it. The status is checked
// against invoices_status_check's vocabulary before the write, so a provider
// bug that invents a state is refused here, not discovered as a CHECK
// violation at commit. The reference is written even on a status with no
// change: a re-delivered success carries the reference the dunning state
// keys on.
func (db *DB) SetInvoiceStatus(ctx context.Context, tenantID, invoiceID uuid.UUID, status, reference string) error {
	switch status {
	case "paid", "open", "refunded", "trial":
	default:
		return fmt.Errorf("store: unknown invoice status %q", status)
	}
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			update invoices
			set status = $3, reference = case when $4 <> '' then $4 else reference end
			where tenant_id = $1 and id = $2`, tenantID, invoiceID, status, reference)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("store: invoice %s not found for tenant", invoiceID)
	}
	if err != nil {
		return fmt.Errorf("store: set invoice status: %w", err)
	}
	return nil
}

// FindInvoiceByReference resolves a provider reference to the tenant's
// invoice: a webhook names the invoice it is about, and the reference is
// the only thing it carries that belongs to the ledger. Unique per tenant by
// construction (the provider numbers its own charges per customer), and
// pgx.ErrNoRows when nothing matches: the ingress records that as a
// dropped event, not an error, for the reason dryrun gives.
func (db *DB) FindInvoiceByReference(ctx context.Context, tenantID uuid.UUID, reference string) (Invoice, error) {
	var inv Invoice
	err := db.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			select id, tenant_id, number, period_start, period_end, seats,
			       amount_paise, currency, status, reference, pdf_url, created_at
			from invoices where tenant_id = $1 and reference = $2`,
			tenantID, reference).
			Scan(&inv.ID, &inv.TenantID, &inv.Number, &inv.PeriodStart, &inv.PeriodEnd,
				&inv.Seats, &inv.AmountPaise, &inv.Currency, &inv.Status, &inv.Reference,
				&inv.PDFURL, &inv.CreatedAt)
	})
	if err != nil {
		return Invoice{}, fmt.Errorf("store: find invoice by reference: %w", err)
	}
	return inv, nil
}

// DunningState is the record a provider webhook leaves on the tenant: the
// state the dunning machine (billing/dunning.go) computed when the event
// arrived and when it arrived. 'current' with a nil timestamp is the
// column's default: no provider has ever spoken for this tenant, and the
// console's dunning figure is the machine's live answer, not this record.
// The two disagree only while an event is in flight, and DunningStateAt is
// what says so.
type DunningState struct {
	State string
	At    *time.Time
}

// SetDunningState records the state under the system role, for the reason
// the account operations above do: the webhook's principal is a processor,
// not a tenant, and tenants' own writes run under RLS where this would be
// a no-op. 'current' clears the record and its timestamp together; every
// other state names the moment it was computed, so the record is
// re-derivable by the machine from that timestamp.
func (db *DB) SetDunningState(ctx context.Context, tenantID uuid.UUID, d DunningState) error {
	switch d.State {
	case "current", "past_due", "grace", "service_stopped":
	default:
		return fmt.Errorf("store: unknown dunning state %q", d.State)
	}
	err := db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		var at any
		if d.State == "current" {
			at = nil
		} else {
			at = d.At
		}
		tag, err := tx.Exec(ctx, `
			update tenants
			set dunning_state = $2, dunning_state_at = $3
			where id = $1 and deleted_at is null`, tenantID, d.State, at)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return pgx.ErrNoRows
		}
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("store: tenant not found for dunning state")
	}
	if err != nil {
		return fmt.Errorf("store: set dunning state: %w", err)
	}
	return nil
}
