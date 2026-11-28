package compliance

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestFormatPaiseINR(t *testing.T) {
	for in, want := range map[int64]string{
		0: "INR 0.00", 4200: "INR 42.00", 15000000: "INR 1,50,000.00", 17700000: "INR 1,77,000.00",
		123456789: "INR 12,34,567.89", 99999: "INR 999.99", 100000: "INR 1,000.00",
	} {
		if got := FormatPaiseINR(in, "INR"); got != want {
			t.Errorf("FormatPaiseINR(%d) = %q, want %q", in, got, want)
		}
	}
}

func TestInvoicePDFPrintsTheLedgerRow(t *testing.T) {
	var buf bytes.Buffer
	now := time.Date(2026, 11, 27, 10, 0, 0, 0, time.UTC)
	if err := InvoicePDF(&buf, InvoiceDoc{
		Number: "INV-2026-0001", IssuedAt: now, PeriodStart: now, PeriodEnd: now.AddDate(0, 1, 0),
		Seats: 25, AmountPaise: 625000, Currency: "INR", Status: "open",
		LegalName: "Acme India Pvt Ltd", GeneratedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.HasPrefix(out, "%PDF-") {
		t.Fatalf("not a PDF: %.20q", out)
	}
	for _, want := range []string{"INV-2026-0001", "25 seats", "INR 6,250.00", "Acme India Pvt Ltd", "Due"} {
		if !strings.Contains(out, want) {
			t.Errorf("PDF lacks %q", want)
		}
	}
	if strings.Contains(out, "GST ") || strings.Contains(out, "18%") {
		t.Error("the PDF claims a tax the ledger does not hold")
	}
}
