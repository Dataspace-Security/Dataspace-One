package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/jackc/pgx/v5"
)

// The commercial operations data (0087): the invoice's line items, the
// provider reference that rides on the invoice row, and the dunning state a
// webhook writes beside the account clock. The lines are tenant-scoped, so
// one tenant's price detail must not read as another's; the reference is
// what a callback later names the invoice by.

func TestInvoiceLinesArePerTenantAndRepeatable(t *testing.T) {
	ctx := context.Background()
	a := newTenant(t, "lines-a")
	b := newTenant(t, "lines-b")

	issue := func(tenant store.Tenant, seats int, paise int64) store.Invoice {
		t.Helper()
		inv, err := testDB.IssueInvoice(ctx, tenant.ID, store.Invoice{
			PeriodStart: time.Now().Add(-time.Hour), PeriodEnd: time.Now(),
			Seats: seats, AmountPaise: paise, Status: "open",
		})
		if err != nil {
			t.Fatalf("issue: %v", err)
		}
		return inv
	}
	invA := issue(a, 25, 2750_00)
	other := issue(b, 10, 1000_00)

	// Two lines of A's invoice, in the order a reconciliation reads them:
	// the seats subscription and the metered add-on beside it.
	lines := []store.InvoiceLine{
		{InvoiceID: invA.ID, Product: "dlp", Feature: "siem",
			Endpoints: 2, UnitPaise: 1500, AmountPaise: 3000},
		{InvoiceID: invA.ID, Product: "dlp", Feature: "edm",
			Endpoints: 1, UnitPaise: 2000, AmountPaise: 2000},
	}
	if err := testDB.RecordInvoiceLines(ctx, a.ID, invA.ID, "dryrun-1", lines); err != nil {
		t.Fatalf("record lines: %v", err)
	}
	got, err := testDB.InvoiceLinesFor(ctx, a.ID, invA.ID)
	if err != nil {
		t.Fatalf("read lines: %v", err)
	}
	// Product then feature, so a printout reads the same every time.
	if len(got) != 2 || got[0].Feature != "edm" || got[1].Feature != "siem" ||
		got[0].Endpoints != 1 || got[1].UnitPaise != 1500 {
		t.Errorf("lines = %+v, want edm then siem in catalogue order", got)
	}

	// Tenant B's ledger: the same call with B's id reads B's rows, which
	// are none, and B's invoices carry no line of A's.
	if bLines, err := testDB.InvoiceLinesFor(ctx, b.ID, invA.ID); err == nil && len(bLines) != 0 {
		t.Errorf("tenant B read tenant A's lines: %+v", bLines)
	}

	// Re-issue: a correction is a new read, not a patch. The same key
	// (tenant, invoice, product, feature) replaces its row, so the metering
	// of a re-billed period does not double-count a line.
	changed := []store.InvoiceLine{
		{InvoiceID: invA.ID, Product: "dlp", Feature: "siem",
			Endpoints: 5, UnitPaise: 1500, AmountPaise: 7500},
	}
	if err := testDB.RecordInvoiceLines(ctx, a.ID, invA.ID, "dryrun-2", changed); err != nil {
		t.Fatalf("re-issue: %v", err)
	}
	again, _ := testDB.InvoiceLinesFor(ctx, a.ID, invA.ID)
	if len(again) != 2 || again[1].Endpoints != 5 || again[1].AmountPaise != 7500 {
		t.Errorf("after re-issue = %+v, want the siem line replaced, edm kept", again)
	}

	// The reference the provider minted rides on the row, and an unknown
	// one resolves to nothing: a callback naming a number this ledger never
	// had is a dropped event, not an error, for the reason the ingress gives.
	if _, err := testDB.FindInvoiceByReference(ctx, a.ID, "dryrun-2"); err != nil {
		t.Errorf("find by the recorded reference: %v", err)
	}
	if _, err := testDB.FindInvoiceByReference(ctx, a.ID, "stripe-ch_123"); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("find by an unknown reference = %v, want a miss", err)
	}
	// A re-issue replaced the reference on the row: the earlier one no
	// longer resolves, and a callback naming it is a dropped event.
	if _, err := testDB.FindInvoiceByReference(ctx, a.ID, "dryrun-1"); err == nil {
		t.Error("a replaced reference still resolves to the invoice")
	}
	_ = other
}

func TestSetInvoiceStatusIsTheLedgerVocabulary(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "invoice-status")
	inv, err := testDB.IssueInvoice(ctx, tenant.ID, store.Invoice{
		PeriodStart: time.Now().Add(-time.Hour), PeriodEnd: time.Now(),
		Seats: 25, AmountPaise: 2750_00, Status: "open",
	})
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	// A provider receipt: the status the receipt named and the reference it
	// carries, written even when the status does not change.
	if err := testDB.SetInvoiceStatus(ctx, tenant.ID, inv.ID, "paid", "dryrun-9"); err != nil {
		t.Fatalf("set paid: %v", err)
	}
	inv, err = testDB.FindInvoiceByReference(ctx, tenant.ID, "dryrun-9")
	if err != nil || inv.Status != "paid" {
		t.Errorf("after the receipt = %+v, %v; want paid under the reference", inv, err)
	}
	// A state the vocabulary does not know is refused here, not discovered
	// as a CHECK violation at commit.
	if err := testDB.SetInvoiceStatus(ctx, tenant.ID, inv.ID, "bounced", ""); err == nil {
		t.Error("an invented status was stored")
	}
	// The miss: no such row for this tenant.
	if err := testDB.SetInvoiceStatus(ctx, tenant.ID, store.NewID(), "paid", ""); err == nil {
		t.Error("a status was set on an invoice that is not the tenant's")
	}
}

func TestSetDunningStateRecordsTheMachineAnswer(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "dunning-record")

	// The default: no provider has spoken for this tenant, and the record
	// is 'current' with no timestamp, the column's own defaults.
	s, err := testDB.BillingState(ctx, tenant.ID)
	if err != nil {
		t.Fatalf("billing state: %v", err)
	}
	if s.DunningState != "current" || s.DunningStateAt != nil {
		t.Errorf("a fresh tenant's dunning record = %s at %v, want current with no timestamp",
			s.DunningState, s.DunningStateAt)
	}

	// A webhook's answer: the state the machine computed, and when it
	// computed it -- the re-derivation the reader half keys on.
	at := time.Now().UTC().Truncate(time.Microsecond)
	if err := testDB.SetDunningState(ctx, tenant.ID, store.DunningState{
		State: "past_due", At: &at,
	}); err != nil {
		t.Fatalf("set past_due: %v", err)
	}
	s, _ = testDB.BillingState(ctx, tenant.ID)
	if s.DunningState != "past_due" || s.DunningStateAt == nil || !s.DunningStateAt.Equal(at) {
		t.Errorf("record = %s at %v, want past_due stamped %s",
			s.DunningState, s.DunningStateAt, at)
	}

	// A recovery clears the record and its timestamp together: the two
	// halves of the state move as one, or a stopped worker leaves a state
	// with no "since" to explain it.
	if err := testDB.SetDunningState(ctx, tenant.ID, store.DunningState{State: "current"}); err != nil {
		t.Fatalf("clear: %v", err)
	}
	s, _ = testDB.BillingState(ctx, tenant.ID)
	if s.DunningState != "current" || s.DunningStateAt != nil {
		t.Errorf("after recovery = %s at %v, want current with the timestamp cleared",
			s.DunningState, s.DunningStateAt)
	}

	// The vocabulary is closed on the write path too, for the reason the
	// check constraint gives.
	if err := testDB.SetDunningState(ctx, tenant.ID, store.DunningState{State: "late"}); err == nil {
		t.Error("an invented dunning state was recorded")
	}
}

func TestMarkPaymentForMovesTheClockByID(t *testing.T) {
	ctx := context.Background()
	tenant := newTenant(t, "payment-clock")

	now := time.Now().UTC().Truncate(time.Microsecond)
	// The clock starts on the first failure and a retry does not restart
	// it: the coalesce is in the SQL, so the second call keeps the first
	// moment, which is the whole of the "a second failed retry does not
	// restart the thirty days" rule the slug form documents.
	if err := testDB.MarkPaymentFailedFor(ctx, tenant.ID, now); err != nil {
		t.Fatalf("mark failed: %v", err)
	}
	s, _ := testDB.BillingState(ctx, tenant.ID)
	if s.PaymentFailedAt == nil || !s.PaymentFailedAt.Equal(now) {
		t.Errorf("clock = %v, want it started at %s", s.PaymentFailedAt, now)
	}
	second := now.Add(2 * time.Hour)
	if err := testDB.MarkPaymentFailedFor(ctx, tenant.ID, second); err != nil {
		t.Fatalf("retry: %v", err)
	}
	s, _ = testDB.BillingState(ctx, tenant.ID)
	if s.PaymentFailedAt == nil || !s.PaymentFailedAt.Equal(now) {
		t.Errorf("a second failure restarted the clock to %v, want %s", s.PaymentFailedAt, now)
	}

	// A successful charge clears the clock and the step together, and lifts
	// only the non-payment suspension: a legal hold outlives a card that
	// finally worked.
	if err := testDB.MarkPaymentRecoveredFor(ctx, tenant.ID); err != nil {
		t.Fatalf("mark recovered: %v", err)
	}
	s, _ = testDB.BillingState(ctx, tenant.ID)
	if s.PaymentFailedAt != nil {
		t.Errorf("a recovered charge left the clock running: %v", s.PaymentFailedAt)
	}
	// The miss: a caller who holds an id the tenant table does not. The
	// store wraps the driver's sentinel, so errors.Is is the way to ask
	// for it.
	if err := testDB.MarkPaymentFailedFor(ctx, store.NewID(), now); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("marking an unknown tenant = %v, want a miss", err)
	}
}
