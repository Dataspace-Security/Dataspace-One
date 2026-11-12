package api

import (
	"io"
	"net/http"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// The provider side of the commercial core: the webhook ingress a payment
// processor posts to, and the summary the usage and billing dashboards read.
//
// The ingress is the one unauthenticated route in the billing surface, and
// it stays safe for the reason every processor's callback is safe: the
// signature is the authentication. The tenant a callback acts on is the one
// the provider named in the body, and the signature proves the body is the
// provider's -- which is the whole of the boundary on a route that carries
// no session. What an event then does is the pure machine's answer
// (billing.EffectOf), so the ingress is a handful of store calls a test can
// assert line by line, and an eventual Stripe or PayPal type swaps in
// behind Options.PaymentProvider without this file changing.

// handleBillingWebhook is POST /api/v1/billing/webhook.
//
// Unauthenticated on purpose: a gateway authenticates with a signature
// header, not a session. The provider's VerifyWebhook is the only gate, and
// its refusal is the only 4xx. The ledger's effects are the machine's: a
// failure starts the dunning clock and records the state, a success
// recovers it, and a refund only moves the invoice the event names.
func (s *Server) handleBillingWebhook(w http.ResponseWriter, r *http.Request) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "could not read the webhook body")
		return
	}
	headers := webhookHeaders(r)

	ev, err := s.paymentProvider.VerifyWebhook(raw, headers)
	if err != nil {
		// The error says which check failed (the key, the signature, the
		// shape) -- the provider's log line, not the caller's. 400 is the
		// answer for every refusal: a body the provider does not accept.
		s.log.Warn("billing webhook not accepted", "err", err)
		writeError(w, r, http.StatusBadRequest, "webhook not accepted")
		return
	}

	// The machine's answer for this event: the state the record takes, and
	// whether the charge's clock starts.
	effect := billing.EffectOf(ev.Kind, time.Now())

	// The invoice the event is about, when it names one: the reference the
	// ledger stored on the invoice row at issue, the only thing that
	// belongs to both sides of the seam.
	if ev.Reference != "" {
		if inv, err := s.db.FindInvoiceByReference(r.Context(), ev.TenantID, ev.Reference); err == nil {
			var status string
			switch ev.Kind {
			case billing.EventChargeSucceeded:
				status = billing.InvoicePaid
			case billing.EventRefundIssued:
				status = billing.InvoiceRefunded
			default:
				status = billing.InvoiceOpen
			}
			if err := s.db.SetInvoiceStatus(r.Context(), ev.TenantID, inv.ID, status, ev.Reference); err != nil {
				s.log.Warn("could not record webhook receipt on invoice",
					"tenant", ev.TenantID, "invoice", inv.Number, "status", status, "err", err)
			}
		} else {
			// An unknown reference is a dropped event, not an error: the
			// processor may have named an invoice this ledger never had
			// (a refund of a charge issued under another deployment), and
			// the ledger's answer is to say so and stay quiet.
			s.log.Warn("billing webhook named an unknown invoice",
				"tenant", ev.TenantID, "reference", ev.Reference)
		}
	}

	// The clock and the record, moved together so the two halves of the
	// dunning state never disagree. Only failure and success touch them; a
	// refund settled the money question without moving either, for the
	// reason EffectOf gives.
	switch ev.Kind {
	case billing.EventChargeFailed:
		if effect.FailedAt == nil {
			break
		}
		if err := s.db.MarkPaymentFailedFor(r.Context(), ev.TenantID, *effect.FailedAt); err != nil {
			s.fail(w, r, err)
			return
		}
		if err := s.db.SetDunningState(r.Context(), ev.TenantID,
			store.DunningState{State: string(effect.State), At: effect.StateAt}); err != nil {
			s.fail(w, r, err)
			return
		}
		s.forgetAccountState(ev.TenantID)
	case billing.EventChargeSucceeded:
		if err := s.db.MarkPaymentRecoveredFor(r.Context(), ev.TenantID); err != nil {
			s.fail(w, r, err)
			return
		}
		if err := s.db.SetDunningState(r.Context(), ev.TenantID,
			store.DunningState{State: string(effect.State), At: effect.StateAt}); err != nil {
			s.fail(w, r, err)
			return
		}
		s.forgetAccountState(ev.TenantID)
	}

	s.log.Info("billing webhook applied", "tenant", ev.TenantID, "kind", ev.Kind, "reference", ev.Reference)
	writeJSON(w, r, http.StatusOK, map[string]any{"accepted": true, "kind": ev.Kind})
}

// webhookHeaders is the ingress's header map, the shape a provider's
// VerifyWebhook takes: one value per canonical key. A signature header the
// gateway repeated is not one the gateway sent, and taking the first is the
// refusal the provider decodes.
func webhookHeaders(r *http.Request) map[string]string {
	out := map[string]string{}
	for k := range r.Header {
		out[http.CanonicalHeaderKey(k)] = r.Header.Get(k)
	}
	return out
}

// handleGetBillingSummary is GET /api/v1/billing/summary: the data the
// usage and billing dashboards read as a page rather than as rows.
//
// Readable by the auditor role, for the reason the ledger is: what a
// workspace owes, what its meters read this period, and what state the
// dunning machine is in are governance facts. The page stays honest about
// the provider: its name is the console's "who collects", and the dunning
// answer is the live machine's, with the record the last event wrote
// beside it so a reader sees the two only disagree while an event is in
// flight.
func (s *Server) handleGetBillingSummary(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	tenantID := p.TenantID
	ctx := r.Context()

	// The two halves of the dunning answer: the record a provider webhook
	// last wrote, and the machine's live computation from the clock.
	state, err := s.db.BillingState(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var live billing.DunningState
	if state.PaymentFailedAt != nil {
		live = billing.DunningStateAt(*state.PaymentFailedAt, time.Now())
	} else {
		live = billing.DunningCurrent
	}
	dunning := map[string]any{
		"state":             string(live),
		"recorded_state":    state.DunningState,
		"payment_failed_at": state.PaymentFailedAt,
		"recorded_at":       state.DunningStateAt,
	}
	if state.PaymentFailedAt != nil {
		dunning["service_stops_at"] = billing.ServiceStopDate(*state.PaymentFailedAt).UTC().Format(time.RFC3339)
	}

	// The meters for the period, the same read the usage page shows, so a
	// dashboard tile and its source never disagree.
	metering := s.meteringLines(ctx, tenantID)

	// The ledger's five newest invoices with their line items: the "why
	// that number" detail a tenant or an auditor asks for, bounded so the
	// page stays cheap to leave open.
	inv, err := s.db.ListInvoices(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows := make([]map[string]any, 0, 5)
	for i := 0; i < len(inv) && i < 5; i++ {
		lines, err := s.db.InvoiceLinesFor(ctx, tenantID, inv[i].ID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		lineRows := make([]map[string]any, 0, len(lines))
		for _, l := range lines {
			lineRows = append(lineRows, map[string]any{
				"product": l.Product, "feature": l.Feature,
				"endpoints": l.Endpoints, "unit_paise": l.UnitPaise, "amount_paise": l.AmountPaise,
			})
		}
		rows = append(rows, map[string]any{
			"id": inv[i].ID.String(), "number": inv[i].Number,
			"period_start": inv[i].PeriodStart.UTC().Format(time.RFC3339),
			"period_end":   inv[i].PeriodEnd.UTC().Format(time.RFC3339),
			"seats":        inv[i].Seats, "amount_paise": inv[i].AmountPaise,
			"currency": inv[i].Currency, "status": inv[i].Status,
			"reference": inv[i].Reference, "created_at": inv[i].CreatedAt.UTC().Format(time.RFC3339),
			"lines": lineRows,
		})
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"provider": s.paymentProvider.Name(),
		"dunning":  dunning,
		"metering": metering,
		"invoices": rows,
	})
}
