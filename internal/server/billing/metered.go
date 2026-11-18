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

// Invoicing built from per-endpoint metering: the service half of the Stage-6
// plan item. The data half is 0087 (invoice_lines beside the 0054 ledger),
// the pure arithmetic half is resolution.go (MeteringLines); this file is the
// glue that reads a tenant's usage rows, turns them into the lines, records
// them on a real invoice row, and hands the total to the provider.
//
// It is a service, not a sweep, on purpose. The period sweep (sweep.go)
// rolls the seat plans a tenant signed up with; this builds the add-on
// invoice the à-la-carte model meters on top of them, one line per paid
// feature a tenant is entitled to. Nothing here runs on a timer yet: the
// platform that calls it periodically (or that a real provider's recurring
// billing triggers) is the next step, and the shape it plugs into is the
// one a test already exercises.

// ErrNoMetering is the honest "nothing to invoice": the tenant holds no
// entitlement row for either product, so there is no metered add-on to bill.
// It is not an error the caller should retry or alarm on; it is the answer.
var ErrNoMetering = errors.New("billing: tenant holds no metered product")

// TablePrice is one row of a live price sheet, the shape
// store.ListFeaturePrices reads out and the on-prem grant could synthesise.
// Named in this package rather than imported from the store so the builder
// stays usable by both editions: SaaS passes catalogue rows, on-prem passes
// the licence grant's price list, and tests pass either.
type TablePrice struct {
	Product Product
	Feature Feature
	Paise   int64
}

// sheetKey is the composite key a price sheet is looked up by. Named local
// rather than reusing anything the api package owns, because this package is
// the one the whole product resolves against and must not depend back on the
// request path.
type sheetKey struct {
	product Product
	feature Feature
}

// TablePriceSource is a PriceSource over an explicit sheet, with the same
// fallback the request path uses: a feature the sheet does not price falls
// back to the compiled-in placeholder rather than invoicing at zero by
// accident.
type TablePriceSource struct {
	prices map[sheetKey]int64
}

// NewTablePriceSource builds a source from sheet rows.
func NewTablePriceSource(rows []TablePrice) PriceSource {
	m := make(map[sheetKey]int64, len(rows))
	for _, r := range rows {
		m[sheetKey{r.Product, r.Feature}] = r.Paise
	}
	return TablePriceSource{prices: m}
}

// UnitPaise returns the sheet price, or the catalogue placeholder.
func (s TablePriceSource) UnitPaise(product Product, feature Feature) int64 {
	if v, ok := s.prices[sheetKey{product, feature}]; ok {
		return v
	}
	return PlaceholderPaise(feature)
}

// MeteredInvoice is the result of one build: the invoice row it recorded,
// the lines it wrote beside it, and the receipt the provider gave back.
type MeteredInvoice struct {
	Invoice store.Invoice
	Lines   []store.InvoiceLine
	Receipt Receipt
}

// IssueMeteredInvoicePass is IssueMeteredInvoice for a caller that holds
// the deployment's live source functions rather than loaded values: the
// sweep's Metering carries a loader, not a snapshot, for the reason its
// comment gives. Prices nil reads as the compiled-in placeholder, Kills
// nil as "nothing is killed", so a caller with no live sheet still gets
// honest lines.
func IssueMeteredInvoicePass(ctx context.Context, db *store.DB, log *slog.Logger,
	provider Provider, m *Metering, tenantID uuid.UUID,
	periodStart, periodEnd, now time.Time) (MeteredInvoice, error) {
	src := PriceSource(CataloguePrices{})
	var kills KillSet
	if m != nil {
		if m.Prices != nil {
			src = m.Prices(ctx)
		}
		if m.Kills != nil {
			kills = m.Kills(ctx)
		}
	}
	return IssueMeteredInvoice(ctx, db, log, provider, src, kills, tenantID, periodStart, periodEnd, now)
}

// IssueMeteredInvoice builds one period's metered invoice for a tenant.
//
// The period's usage rows are the distinct live endpoints with each paid
// feature effective (store.MeterFeature, per the entitlement's product),
// priced by src, and one line each via the pure resolver -- so a killed
// feature (kills) yields no line at all, matching the metering the usage
// page shows. The lines sum to the invoice total; the provider sees only
// the total, which is the seam's whole contract.
//
// The order of the writes is the order a reconciliation reads: charge the
// provider first (the receipt's reference and status are what the invoice
// row records), issue the row, then record its lines. A failure between the
// row and the lines leaves an invoice with no detail, which a re-issue for
// the same period replaces line-by-line (RecordInvoiceLines upserts) -- and
// the same total, since the period's meters are what they were.
//
// Now is the period's meter reading time; the caller passes the period
// boundary, not a wall clock it did not intend to bill from, for the
// reason NextPeriodEnd gives.
func IssueMeteredInvoice(ctx context.Context, db *store.DB, log *slog.Logger,
	provider Provider, src PriceSource, kills KillSet,
	tenantID uuid.UUID, periodStart, periodEnd, now time.Time) (MeteredInvoice, error) {
	// The workspace's negotiated feature prices (0089) sit over the deployment
	// price sheet for this invoice alone.
	custom, err := tenantCustomPrices(ctx, db, tenantID)
	if err != nil {
		return MeteredInvoice{}, err
	}
	src = WithCustomPrices(src, custom)

	ents, err := db.TenantEntitlements(ctx, tenantID)
	if err != nil {
		return MeteredInvoice{}, fmt.Errorf("billing: metered invoice: %w", err)
	}
	if len(ents) == 0 {
		return MeteredInvoice{}, ErrNoMetering
	}

	lines := make([]store.InvoiceLine, 0, 8)
	var total int64
	for _, ent := range ents {
		product := Product(ent.Product)
		view := NewEntitlementView(product, ent.AllowedFeatures)

		// The distinct-endpoint count per paid feature the entitlement
		// allows, withheld before metering when the kill switch has it,
		// exactly as the request path's meteringLines does.
		counts := map[Feature]int{}
		for _, f := range PaidFeatures(product) {
			if !view.Allowed[f] || kills.Killed(product, f) {
				continue
			}
			n, err := db.MeterFeature(ctx, tenantID, string(product), string(f))
			if err != nil {
				// One feature's meter failing must not invoice the rest at a
				// wrong total: the invoice total is the sum of its lines,
				// and a skipped line reads as zero usage for a feature that
				// was on. Fail the build; the next pass re-reads the meter.
				return MeteredInvoice{}, fmt.Errorf("billing: metered invoice: meter %s/%s: %w",
					product, f, err)
			}
			counts[f] = n
		}

		for _, ml := range MeteringLines(src, view, counts) {
			if kills.Killed(ml.Product, ml.Feature) {
				continue
			}
			lines = append(lines, store.InvoiceLine{
				Product:     string(ml.Product),
				Feature:     string(ml.Feature),
				Endpoints:   ml.DistinctEndpoints,
				UnitPaise:   ml.UnitPaise,
				AmountPaise: ml.AmountPaise,
			})
			total += ml.AmountPaise
		}
	}

	// The provider sees the total only; the reference it mints is what the
	// invoice row and the webhook ingress key on.
	receipt, err := provider.Charge(ctx, Charge{
		TenantID: tenantID, AmountPaise: total, Currency: "INR",
		Description: fmt.Sprintf("metered, %d line(s), %s to %s", len(lines),
			periodStart.UTC().Format(time.DateOnly), periodEnd.UTC().Format(time.DateOnly)),
	})
	if err != nil {
		return MeteredInvoice{}, fmt.Errorf("billing: %s provider: %w", provider.Name(), err)
	}

	inv, err := db.IssueInvoice(ctx, tenantID, store.Invoice{
		PeriodStart: periodStart, PeriodEnd: periodEnd,
		AmountPaise: total, Status: receipt.Status,
		Reference: receipt.Reference, CreatedAt: now,
	})
	if err != nil {
		return MeteredInvoice{}, err
	}
	for i := range lines {
		lines[i].InvoiceID = inv.ID
	}
	if err := db.RecordInvoiceLines(ctx, tenantID, inv.ID, receipt.Reference, lines); err != nil {
		return MeteredInvoice{}, err
	}
	if log != nil {
		log.Info("metered invoice issued", "tenant", tenantID, "invoice", inv.Number,
			"lines", len(lines), "amount_paise", total, "reference", receipt.Reference)
	}
	return MeteredInvoice{Invoice: inv, Lines: lines, Receipt: receipt}, nil
}
