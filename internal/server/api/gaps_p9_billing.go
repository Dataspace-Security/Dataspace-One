package api

import (
	"bytes"
	"fmt"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/google/uuid"
)

// Invoice PDFs (GC11): GET /api/v1/billing/invoices/{id}/pdf draws one
// ledger row (and its metered lines) as a PDF. Read by the same roles as
// the invoice list: owners, admins and auditors. Nothing is printed that
// the ledger does not hold -- no tax lines, since the ledger records none.

// invoicePDFPath is where an invoice's PDF is served; invoiceToJSON puts it
// in pdf_url for a row that has no stored PDF of its own.
func invoicePDFPath(id uuid.UUID) string {
	return "/api/v1/billing/invoices/" + id.String() + "/pdf"
}

func (s *Server) handleInvoicePDF(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed invoice id")
		return
	}
	invoices, err := s.db.ListInvoices(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	found := -1
	for i, inv := range invoices {
		if inv.ID == id {
			found = i
			break
		}
	}
	if found < 0 {
		writeError(w, r, http.StatusNotFound, "invoice not found")
		return
	}
	inv := invoices[found]
	lines, err := s.db.InvoiceLinesFor(r.Context(), p.TenantID, inv.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	details, err := s.db.BillingDetails(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tenant, err := s.db.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	doc := compliance.InvoiceDoc{
		Number: inv.Number, IssuedAt: inv.CreatedAt, PeriodStart: inv.PeriodStart, PeriodEnd: inv.PeriodEnd,
		Seats: inv.Seats, AmountPaise: inv.AmountPaise, Currency: inv.Currency, Status: inv.Status,
		Reference: inv.Reference, WorkspaceName: tenant.Name,
		LegalName: details.LegalName, GSTIN: details.GSTIN, InvoiceEmail: details.InvoiceEmail, PONumber: details.PONumber,
		GeneratedAt: time.Now(),
	}
	for _, l := range lines {
		doc.Lines = append(doc.Lines, compliance.InvoiceLine{
			Product: l.Product, Feature: l.Feature, Endpoints: l.Endpoints, UnitPaise: l.UnitPaise, AmountPaise: l.AmountPaise,
		})
	}
	var buf bytes.Buffer
	if err := compliance.InvoicePDF(&buf, doc); err != nil {
		s.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", "invoice-"+safeFileName(inv.Number)+".pdf"))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(buf.Bytes())
}

// safeFileName keeps letters, digits and - _ . from s.
func safeFileName(s string) string {
	out := make([]rune, 0, len(s))
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_', c == '.':
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return "invoice"
	}
	return string(out)
}
