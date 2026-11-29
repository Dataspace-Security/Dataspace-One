package compliance

import (
	"fmt"
	"io"
	"strings"
	"time"
)

// An invoice as a PDF (GC11), drawn with the same hand-rolled writer as the
// report packs: the billing ledger's own row and, for a metered invoice, its
// lines -- nothing that is not on those rows. It lives here only because the
// PDF writer does.

// InvoiceLine is one metered line, as invoice_lines holds it.
type InvoiceLine struct {
	Product     string
	Feature     string
	Endpoints   int
	UnitPaise   int64
	AmountPaise int64
}

// InvoiceDoc is everything an invoice PDF prints.
type InvoiceDoc struct {
	Number      string
	IssuedAt    time.Time
	PeriodStart time.Time
	PeriodEnd   time.Time
	Seats       int
	AmountPaise int64
	Currency    string
	Status      string
	Reference   string
	Lines       []InvoiceLine

	WorkspaceName string
	LegalName     string
	GSTIN         string
	InvoiceEmail  string
	PONumber      string
	GeneratedAt   time.Time
}

// FormatPaiseINR writes paise as rupees with Indian digit grouping
// (1,50,000.00), prefixed by the currency code: the PDF's fonts carry no
// rupee sign.
func FormatPaiseINR(paise int64, currency string) string {
	neg := paise < 0
	if neg {
		paise = -paise
	}
	rupees, frac := paise/100, paise%100
	digits := fmt.Sprint(rupees)
	var grouped string
	if len(digits) <= 3 {
		grouped = digits
	} else {
		head, tail := digits[:len(digits)-3], digits[len(digits)-3:]
		var parts []string
		for len(head) > 2 {
			parts = append([]string{head[len(head)-2:]}, parts...)
			head = head[:len(head)-2]
		}
		if head != "" {
			parts = append([]string{head}, parts...)
		}
		grouped = strings.Join(parts, ",") + "," + tail
	}
	if currency == "" {
		currency = "INR"
	}
	sign := ""
	if neg {
		sign = "-"
	}
	return fmt.Sprintf("%s %s%s.%02d", currency, sign, grouped, frac)
}

func invoiceStatusLabel(s string) string {
	switch s {
	case "paid":
		return "Paid"
	case "open":
		return "Due"
	case "refunded":
		return "Refunded"
	case "trial":
		return "Trial (nothing charged)"
	}
	return s
}

// InvoicePDF writes one invoice.
func InvoicePDF(w io.Writer, in InvoiceDoc) error {
	const day = "2 January 2006"
	b := newPDFBuilder()
	b.addLine(pdfLine{text: "Invoice " + in.Number, font: fontBold, size: 20, gapAfter: 6})
	if in.WorkspaceName != "" {
		b.addLine(pdfLine{text: "DSS ONE workspace: " + in.WorkspaceName, font: fontRegular, size: 10.5, gapAfter: 16})
	}

	b.addLine(pdfLine{text: "Issued: " + in.IssuedAt.UTC().Format(day), font: fontRegular, size: 10.5, gapAfter: 3})
	b.addLine(pdfLine{text: fmt.Sprintf("Period: %s to %s", in.PeriodStart.UTC().Format(day), in.PeriodEnd.UTC().Format(day)),
		font: fontRegular, size: 10.5, gapAfter: 3})
	b.addLine(pdfLine{text: "Status: " + invoiceStatusLabel(in.Status), font: fontRegular, size: 10.5, gapAfter: 3})
	if in.Reference != "" {
		b.addLine(pdfLine{text: "Payment reference: " + in.Reference, font: fontRegular, size: 10.5, gapAfter: 3})
	}

	b.addLine(pdfLine{text: "Billed to", font: fontBold, size: 12, gapBefore: 14, gapAfter: 4})
	billed := false
	for _, kv := range [][2]string{
		{"", in.LegalName}, {"GSTIN: ", in.GSTIN}, {"Invoice email: ", in.InvoiceEmail}, {"PO number: ", in.PONumber},
	} {
		if strings.TrimSpace(kv[1]) == "" {
			continue
		}
		billed = true
		b.addLine(pdfLine{text: kv[0] + kv[1], font: fontRegular, size: 10.5, gapAfter: 2})
	}
	if !billed {
		b.addLine(pdfLine{text: "No billing details were on file when this was generated.", font: fontRegular, size: 10.5})
	}

	b.addLine(pdfLine{text: "Charges", font: fontBold, size: 12, gapBefore: 14, gapAfter: 4})
	if len(in.Lines) == 0 {
		b.addLine(pdfLine{
			text: fmt.Sprintf("Devices: %d seats for the period   %s", in.Seats, FormatPaiseINR(in.AmountPaise, in.Currency)),
			font: fontRegular, size: 10.5, gapAfter: 2,
		})
	}
	for _, l := range in.Lines {
		b.addLine(pdfLine{
			text: fmt.Sprintf("%s, %s: %d endpoints x %s   %s", l.Product, l.Feature, l.Endpoints,
				FormatPaiseINR(l.UnitPaise, in.Currency), FormatPaiseINR(l.AmountPaise, in.Currency)),
			font: fontRegular, size: 10.5, gapAfter: 2,
		})
	}
	b.addLine(pdfLine{text: "Total: " + FormatPaiseINR(in.AmountPaise, in.Currency), font: fontBold, size: 12.5, gapBefore: 8, gapAfter: 18})

	b.addLine(pdfLine{
		text: "Generated " + in.GeneratedAt.UTC().Format("2 January 2006 15:04") +
			" UTC from the DSS ONE billing ledger. The amounts are the ledger's own; nothing on this page is estimated.",
		font: fontRegular, size: 9,
	})
	return b.write(w)
}
