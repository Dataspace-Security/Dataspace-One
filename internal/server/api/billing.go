package api

import (
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/jackc/pgx/v5"
)

// Billing and plan: what this workspace pays for, how much of it is in use,
// and every invoice so far.
//
// The payment provider is the seam main wires in (Options.PaymentProvider,
// default billing.Manual): an invoice is recorded as owed and, on manual,
// nothing is charged. The console says so, docs/features/14-plans-and-
// billing.md says so, and the response carries the provider's name so a
// client can say so too. A dry-run or a real gateway runs the same code
// path, so "who collects" changes in one place.
//
// Reads are open to the auditor role as well as owners and admins -- what
// the workspace is paying for and the invoices behind it are governance
// facts. Changing the plan, or cancelling, is the owner's alone: an admin
// runs the fleet, the owner signs the cheque. Adding seats and keeping the
// invoice details current are an admin's job.

func (s *Server) billingProvider() billing.Provider { return s.paymentProvider }

// ownerOr403 is the billing.change guard: plan change, cancel and keep. Only
// the owner holds billing.change among the built-in roles (an admin may add
// seats and keep invoice details, which stay on requireAdmin), and the
// refusal text is the one this guard has always given.
func (s *Server) ownerOr403(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	return s.requireWith(w, r, rbac.BillingChange, "only the workspace owner can do this")
}

type billingSeatsJSON struct {
	Used    int  `json:"used"`
	Limit   int  `json:"limit"`
	Left    int  `json:"left"`
	NearCap bool `json:"near_cap"`
}

type billingTotalsJSON struct {
	// Per seat per month, and the workspace's monthly and per-period totals,
	// all in paise. Custom marks a plan with no list price, where every
	// figure is zero and must not be read as free.
	PerSeatPaise int64  `json:"per_seat_paise"`
	MonthlyPaise int64  `json:"monthly_paise"`
	PeriodPaise  int64  `json:"period_paise"`
	Currency     string `json:"currency"`
	Custom       bool   `json:"custom"`
	// Negotiated marks a workspace charged a price its operator agreed with
	// it rather than the list price: the page says so instead of showing a
	// figure that differs from the plan card with no explanation.
	Negotiated bool `json:"negotiated"`
}

type billingDetailsJSON struct {
	LegalName    string `json:"legal_name"`
	GSTIN        string `json:"gstin"`
	InvoiceEmail string `json:"invoice_email"`
	PONumber     string `json:"po_number"`
}

type billingPaymentMethodJSON struct {
	Kind       string  `json:"kind"`
	CardLast4  *string `json:"card_last4"`
	CardExpiry *string `json:"card_expiry"`
	Provider   string  `json:"provider"`
}

type billingPlanJSON struct {
	Key          string   `json:"key"`
	Name         string   `json:"name"`
	MonthlyPaise int64    `json:"monthly_paise"`
	YearlyPaise  int64    `json:"yearly_paise"`
	MaxDevices   int      `json:"max_devices"`
	Custom       bool     `json:"custom"`
	Features     []string `json:"features"`
	// Includes are the gated features the plan has (billing.AllFeatures
	// keys); RetentionCapDays is the most days of events it keeps, 0 for
	// no cap. What the console compares to say what a downgrade stops.
	Includes         []billing.Feature `json:"includes"`
	RetentionCapDays int               `json:"retention_cap_days"`
}

type billingResponse struct {
	Plan        string           `json:"plan"`
	Cycle       string           `json:"cycle"`
	Region      string           `json:"region"`
	Seats       billingSeatsJSON `json:"seats"`
	PendingPlan *string          `json:"pending_plan"`
	// TrialOf is the plan a trial was started for (sign-up's choice), set
	// only while plan is "trial". pending_plan is nil then: a trial has
	// no scheduled downgrade, and choosing TrialOf converts rather than
	// answering "already on that plan".
	TrialOf           *string                  `json:"trial_of"`
	PeriodEndsAt      *time.Time               `json:"period_ends_at"`
	TrialEndsAt       *time.Time               `json:"trial_ends_at"`
	CancelAtPeriodEnd bool                     `json:"cancel_at_period_end"`
	Totals            billingTotalsJSON        `json:"totals"`
	Details           billingDetailsJSON       `json:"details"`
	PaymentMethod     billingPaymentMethodJSON `json:"payment_method"`
	Plans             []billingPlanJSON        `json:"plans"`
	// NextInvoice is the seat invoice the period-end sweep will issue next
	// (billing.ForecastNextInvoice), or null when none will be: a trial, a
	// cancellation at period end, or a contract-priced plan (GC11).
	NextInvoice *billing.NextInvoice `json:"next_invoice"`
}

type invoiceJSON struct {
	ID          string    `json:"id"`
	Number      string    `json:"number"`
	PeriodStart time.Time `json:"period_start"`
	PeriodEnd   time.Time `json:"period_end"`
	Seats       int       `json:"seats"`
	AmountPaise int64     `json:"amount_paise"`
	Currency    string    `json:"currency"`
	Status      string    `json:"status"`
	// Reference is the provider's own identifier for the collection (0087):
	// empty on a manual invoice, the dry-run's sequence on a simulated one,
	// and the charge id a real gateway hands back. The webhook ingress
	// resolves its events against it.
	Reference string    `json:"reference"`
	PDFURL    *string   `json:"pdf_url"`
	CreatedAt time.Time `json:"created_at"`
}

func invoiceToJSON(inv store.Invoice) invoiceJSON {
	out := invoiceJSON{
		ID: inv.ID.String(), Number: inv.Number, PeriodStart: inv.PeriodStart, PeriodEnd: inv.PeriodEnd,
		Seats: inv.Seats, AmountPaise: inv.AmountPaise, Currency: inv.Currency, Status: inv.Status,
		Reference: inv.Reference, PDFURL: inv.PDFURL, CreatedAt: inv.CreatedAt,
	}
	if out.PDFURL == nil {
		// Drawn on request from this row (gaps_p9_billing.go, GC11).
		u := invoicePDFPath(inv.ID)
		out.PDFURL = &u
	}
	return out
}

func planCatalogueJSON() []billingPlanJSON {
	out := make([]billingPlanJSON, 0, len(billing.Plans))
	for _, p := range billing.Plans {
		out = append(out, billingPlanJSON{
			Key: p.Key, Name: p.Name, MonthlyPaise: p.MonthlyPaise, YearlyPaise: p.YearlyPaise,
			MaxDevices: p.MaxDevices, Custom: p.Custom, Features: p.Features,
			Includes: billing.Includes(p.Key), RetentionCapDays: billing.RetentionCapDays(p.Key),
		})
	}
	return out
}

func detailsToJSON(d store.BillingDetails) billingDetailsJSON {
	return billingDetailsJSON{LegalName: d.LegalName, GSTIN: d.GSTIN, InvoiceEmail: d.InvoiceEmail, PONumber: d.PONumber}
}

// billingSummary assembles the GET body. Shared by every write handler, so
// a change answers with the same shape the page already holds.
func (s *Server) billingSummary(r *http.Request, p tenancy.Principal) (billingResponse, error) {
	state, err := s.db.BillingState(r.Context(), p.TenantID)
	if err != nil {
		return billingResponse{}, err
	}
	used, err := s.db.SeatsInUse(r.Context(), p.TenantID)
	if err != nil {
		return billingResponse{}, err
	}
	details, err := s.db.BillingDetails(r.Context(), p.TenantID)
	if err != nil {
		return billingResponse{}, err
	}

	totals := billingTotalsJSON{Currency: "INR"}
	custom, err := billing.ParseCustomPrices(state.CustomPrices)
	if err != nil {
		return billingResponse{}, err
	}
	if per, err := billing.PerSeatWith(state.Plan, state.Cycle, custom); err == nil {
		totals.Negotiated = custom.PerDevice != nil
		totals.PerSeatPaise = per
		totals.MonthlyPaise = per * int64(state.SeatLimit)
		totals.PeriodPaise = totals.MonthlyPaise * int64(billing.PeriodMonths(state.Cycle))
	} else if errors.Is(err, billing.ErrCustomPlan) {
		totals.Custom = true
	}

	// While on trial, pending_plan is the plan being trialled (sign-up
	// stores the choice there), not a scheduled downgrade; report it as
	// trial_of so the page says "trial of Team" rather than "changing to
	// Team at period end".
	pending, trialOf := state.PendingPlan, (*string)(nil)
	if state.Plan == billing.PlanTrial {
		pending, trialOf = nil, state.PendingPlan
	}

	next, err := billing.ForecastNextInvoice(billing.State{
		Plan: state.Plan, Cycle: state.Cycle, PendingPlan: state.PendingPlan,
		PeriodEndsAt: state.PeriodEndsAt, CancelAtPeriodEnd: state.CancelAtPeriodEnd,
	}, state.SeatLimit, custom)
	if err != nil {
		return billingResponse{}, err
	}

	return billingResponse{
		NextInvoice: next,
		Plan:        state.Plan, Cycle: state.Cycle, Region: state.Region,
		Seats: billingSeatsJSON{
			Used: used, Limit: state.SeatLimit,
			Left: billing.SeatsLeft(state.SeatLimit, used), NearCap: billing.NearCap(state.SeatLimit, used),
		},
		PendingPlan: pending, TrialOf: trialOf, PeriodEndsAt: state.PeriodEndsAt, TrialEndsAt: state.TrialEndsAt,
		CancelAtPeriodEnd: state.CancelAtPeriodEnd,
		Totals:            totals,
		Details:           detailsToJSON(details),
		PaymentMethod: billingPaymentMethodJSON{
			Kind: details.PaymentMethodKind, CardLast4: details.CardLast4, CardExpiry: details.CardExpiry,
			Provider: s.billingProvider().Name(),
		},
		Plans: planCatalogueJSON(),
	}, nil
}

// handleGetBilling is the page.
func (s *Server) handleGetBilling(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	body, err := s.billingSummary(r, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, body)
}

type changePlanRequest struct {
	Plan  string `json:"plan"`
	Cycle string `json:"cycle"`
	// Reason is read only when the workspace requires a second person to
	// approve plan changes (change_approval_settings); ignored otherwise.
	Reason string `json:"reason,omitempty"`
}

// handleChangePlan moves the workspace between plans.
//
// An upgrade applies now: the plan changes, a new period starts today, and
// one invoice for it is issued through the provider. A downgrade is
// scheduled: pending_plan is set and the sweep in internal/server/billing
// applies it when the paid period ends, so nothing above the lower plan's
// limits is lost before it was paid for. Enterprise has no list price, so
// asking for it records the interest and answers "contact sales" rather
// than inventing a number.
func (s *Server) handleChangePlan(w http.ResponseWriter, r *http.Request) {
	p, ok := s.ownerOr403(w, r)
	if !ok {
		return
	}
	var req changePlanRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if _, known := billing.Find(req.Plan); !known {
		writeError(w, r, http.StatusBadRequest, "unknown plan")
		return
	}
	if req.Cycle == "" {
		req.Cycle = billing.CycleMonthly
	}
	if !billing.ValidCycle(req.Cycle) {
		writeError(w, r, http.StatusBadRequest, "cycle must be monthly or yearly")
		return
	}
	s.planChange(w, r, p, req, false)
}

// planChange is the rest of handleChangePlan. approved is true only when a
// second person has approved this exact change (change_approval.go): it then
// skips the approval gate and runs against the state as it is now.
func (s *Server) planChange(w http.ResponseWriter, r *http.Request, p tenancy.Principal, req changePlanRequest, approved bool) {
	plan, _ := billing.Find(req.Plan)

	cur, err := s.db.BillingState(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	used, err := s.db.SeatsInUse(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	if plan.Custom {
		s.auditOn(r, p, "billing.contact_sales", "tenant", p.TenantID.String(), map[string]any{
			"from": cur.Plan, "to": plan.Key, "cycle": req.Cycle,
		})
		writeJSON(w, r, http.StatusOK, map[string]any{
			"result":  "contact_sales",
			"message": "Enterprise is priced per contract. Sales will email the workspace owners within one business day.",
		})
		return
	}
	if plan.MaxDevices > 0 && used > plan.MaxDevices {
		writeError(w, r, http.StatusConflict, fmt.Sprintf(
			"%s allows %d devices and this workspace has %d enrolled; retire devices first",
			plan.Name, plan.MaxDevices, used))
		return
	}

	now := time.Now()
	change := billing.Classify(cur.Plan, plan.Key)
	// A trial converts to whichever plan is chosen, including the one it
	// was started for: pending_plan holds sign-up's choice, and confirming
	// it is the conversion, not "already on that plan".
	converting := cur.Plan == billing.PlanTrial
	if converting {
		change = billing.ChangeUpgrade
	}
	if change == billing.ChangeSame {
		switch {
		case req.Cycle == cur.Cycle:
			writeError(w, r, http.StatusConflict, "already on that plan and cycle")
			return
		case req.Cycle == billing.CycleMonthly && cur.PeriodEndsAt != nil:
			// A paid year cannot be shortened. There is no pending_cycle
			// column to schedule this on, so the answer is the honest one:
			// ask again when the year is up.
			writeError(w, r, http.StatusConflict, fmt.Sprintf(
				"a yearly period cannot be shortened; switch to monthly once it renews on %s",
				cur.PeriodEndsAt.Format("2 Jan 2006")))
			return
		default:
			change = billing.ChangeUpgrade
		}
	}

	// Every refusal above has been given by now, so a request that is parked
	// for approval is one that would otherwise have been applied. Direct mode
	// (the default) falls straight through.
	if !approved && s.gateChange(w, r, p, store.ChangeActionBilling,
		planParams{Plan: plan.Key, Cycle: req.Cycle}, req.Reason) {
		return
	}

	if change == billing.ChangeDowngrade && cur.PeriodEndsAt != nil {
		next := cur
		next.PendingPlan = &plan.Key
		next.CancelAtPeriodEnd = false
		// The state change and its audit row commit in one transaction.
		if err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
			if err := s.db.SetBillingStateTx(ctx, tx, p.TenantID, next); err != nil {
				return err
			}
			return s.auditInTx(ctx, tx, p, "billing.plan_schedule", "tenant", p.TenantID.String(), map[string]any{
				"from": cur.Plan, "to": plan.Key, "effective_at": cur.PeriodEndsAt,
			})
		}); err != nil {
			s.fail(w, r, err)
			return
		}
		body, err := s.billingSummary(r, p)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusOK, body)
		return
	}

	// Applies now. A downgrade with no period to wait for (a workspace
	// with no paid period cannot be on a plan it has not paid for) takes
	// this path too.
	periodEnd := billing.NextPeriodEnd(now, req.Cycle)
	seats := cur.SeatLimit
	if plan.MaxDevices > 0 && seats > plan.MaxDevices {
		seats = plan.MaxDevices
	}
	next := cur
	next.Plan = plan.Key
	next.Cycle = req.Cycle
	next.SeatLimit = seats
	next.PendingPlan = nil
	next.PeriodEndsAt = &periodEnd
	next.CancelAtPeriodEnd = false
	reason := "owner request"
	if converting {
		reason = "trial converted"
	}
	planDetail := map[string]any{
		"from": cur.Plan, "to": plan.Key, "from_cycle": cur.Cycle, "cycle": req.Cycle, "seats": seats,
	}
	if converting && cur.PendingPlan != nil {
		planDetail["trial_of"] = *cur.PendingPlan
	}
	// The plan state, its history row, and its audit row commit in one
	// transaction so a crash before the external invoice call cannot leave a
	// live plan change without an audit entry.
	if err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.SetBillingStateTx(ctx, tx, p.TenantID, next); err != nil {
			return err
		}
		if _, err := s.db.RecordPlanChangeTx(ctx, tx, store.PlanChange{
			TenantID: p.TenantID, FromPlan: cur.Plan, ToPlan: plan.Key,
			EffectiveAt: now, Actor: p.Email, Reason: reason,
		}); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "billing.plan_change", "tenant", p.TenantID.String(), planDetail)
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	// An owner paying their way out of an ended trial is let back in on the
	// next request, not when the cached trial_ended state expires.
	s.forgetAccountState(p.TenantID)
	// The charge is an external provider call, so it follows the database
	// transaction; a failed charge leaves the plan state and its record.
	inv, err := billing.IssuePeriodInvoice(r.Context(), s.db, s.billingProvider(), p.TenantID,
		plan.Key, req.Cycle, seats, now, periodEnd, now)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "billing.invoice_issued", "tenant", p.TenantID.String(), map[string]any{
		"plan": plan.Key, "cycle": req.Cycle, "seats": seats,
		"invoice": inv.Number, "amount_paise": inv.AmountPaise,
	})
	body, err := s.billingSummary(r, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, body)
}

type addSeatsRequest struct {
	Add int `json:"add"`
}

// handleAddSeats raises the seat limit. Not invoiced here: the seats go on
// the next period's invoice at the plan's rate, which is what the response
// says. Proration within a period is not computed by this ledger.
func (s *Server) handleAddSeats(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req addSeatsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if req.Add <= 0 || req.Add > 10_000 {
		writeError(w, r, http.StatusBadRequest, "add must be between 1 and 10000 seats")
		return
	}
	cur, err := s.db.BillingState(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if cur.Plan == billing.PlanCancelled {
		writeError(w, r, http.StatusConflict, "the subscription has ended; choose a plan first")
		return
	}
	if plan, known := billing.Find(cur.Plan); known && plan.MaxDevices > 0 && cur.SeatLimit+req.Add > plan.MaxDevices {
		writeError(w, r, http.StatusConflict, fmt.Sprintf(
			"%s allows at most %d devices; upgrade to add more", plan.Name, plan.MaxDevices))
		return
	}
	next := cur
	next.SeatLimit = cur.SeatLimit + req.Add
	// The seat change and its audit row commit in one transaction.
	if err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.SetBillingStateTx(ctx, tx, p.TenantID, next); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "billing.seats_add", "tenant", p.TenantID.String(), map[string]any{
			"add": req.Add, "before": cur.SeatLimit, "after": next.SeatLimit,
		})
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	body, err := s.billingSummary(r, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, body)
}

type cancelRequest struct {
	Reason string `json:"reason"`
}

// handleCancel ends the subscription at period end, and tells the owners.
func (s *Server) handleCancel(w http.ResponseWriter, r *http.Request) {
	p, ok := s.ownerOr403(w, r)
	if !ok {
		return
	}
	var req cancelRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" {
		writeError(w, r, http.StatusBadRequest, "a reason is required")
		return
	}
	if len(req.Reason) > 500 {
		writeError(w, r, http.StatusBadRequest, "reason must be 500 characters or fewer")
		return
	}
	cur, err := s.db.BillingState(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if cur.PeriodEndsAt == nil || cur.Plan == billing.PlanCancelled {
		writeError(w, r, http.StatusConflict, "there is no paid subscription to cancel")
		return
	}
	next := cur
	next.CancelAtPeriodEnd = true
	next.PendingPlan = nil
	// The cancellation and its audit row commit in one transaction.
	if err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.SetBillingStateTx(ctx, tx, p.TenantID, next); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "billing.cancel", "tenant", p.TenantID.String(), map[string]any{
			"reason": req.Reason, "period_ends_at": cur.PeriodEndsAt,
		})
	}); err != nil {
		s.fail(w, r, err)
		return
	}

	notified := s.notifyOwners(r, p, "Subscription cancelled at period end", fmt.Sprintf(
		"%s cancelled this workspace's %s subscription. It stays on that plan until %s and is marked cancelled then.\n\n"+
			"Reason given: %s\n\n"+
			"Any owner can undo this from Billing & plan until the period ends.\n",
		p.Email, cur.Plan, cur.PeriodEndsAt.Format("2 Jan 2006"), req.Reason))

	body, err := s.billingSummary(r, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"billing": body, "notified": notified})
}

// notifyOwners emails every owner of the workspace, and says what it did.
// "not configured" when there is no relay, never a failure: the change
// itself has already been made.
func (s *Server) notifyOwners(r *http.Request, p tenancy.Principal, subject, body string) string {
	if s.mailer == nil {
		return "email not configured"
	}
	users, err := s.db.ListUsers(r.Context(), p.TenantID)
	if err != nil {
		s.log.Warn("could not list owners to notify", "err", err)
		return "owners could not be listed"
	}
	sent := 0
	for _, u := range users {
		if u.Role != "owner" || u.Disabled {
			continue
		}
		if err := s.mailer.Send(r.Context(), u.Email, subject, body); err != nil {
			s.log.Warn("owner notice not sent", "to", u.Email, "err", err)
			continue
		}
		sent++
	}
	return fmt.Sprintf("%d owner(s) emailed", sent)
}

// handleKeep undoes a cancellation.
func (s *Server) handleKeep(w http.ResponseWriter, r *http.Request) {
	p, ok := s.ownerOr403(w, r)
	if !ok {
		return
	}
	cur, err := s.db.BillingState(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !cur.CancelAtPeriodEnd {
		writeError(w, r, http.StatusConflict, "the subscription is not cancelling")
		return
	}
	next := cur
	next.CancelAtPeriodEnd = false
	// The undo and its audit row commit in one transaction.
	if err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		if err := s.db.SetBillingStateTx(ctx, tx, p.TenantID, next); err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "billing.keep", "tenant", p.TenantID.String(), nil)
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	body, err := s.billingSummary(r, p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, body)
}

type billingDetailsRequest struct {
	LegalName         string `json:"legal_name"`
	GSTIN             string `json:"gstin"`
	InvoiceEmail      string `json:"invoice_email"`
	PONumber          string `json:"po_number"`
	PaymentMethodKind string `json:"payment_method_kind"`
}

// handlePutBillingDetails saves what prints on the invoice and how the
// workspace pays. 'card' is refused outright: there is no provider to
// tokenise one, and recording four digits somebody typed would be a lie
// about where the money comes from. 'invoice' (NEFT, net 30) is a real
// choice today -- finance collects against the open invoice -- and the
// board limits it to yearly Team and Enterprise.
func (s *Server) handlePutBillingDetails(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req billingDetailsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	for name, v := range map[string]string{"legal_name": req.LegalName, "gstin": req.GSTIN, "po_number": req.PONumber} {
		if len(v) > 200 {
			writeError(w, r, http.StatusBadRequest, name+" must be 200 characters or fewer")
			return
		}
	}
	gstin, err := billing.NormalizeGSTIN(req.GSTIN)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	req.GSTIN = gstin
	if e := strings.TrimSpace(req.InvoiceEmail); e != "" {
		if _, err := mail.ParseAddress(e); err != nil {
			writeError(w, r, http.StatusBadRequest, "invoice_email is not a valid address")
			return
		}
	}
	if req.PaymentMethodKind == "" {
		req.PaymentMethodKind = "none"
	}
	cur, err := s.db.BillingState(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	switch req.PaymentMethodKind {
	case "none":
	case "card":
		// No provider this build ships with tokenises a card: the manual
		// one collects nothing and the dry-run simulates a charge
		// without holding a card on file. Recording four digits somebody
		// typed would be a lie about where the money comes from, so the
		// refusal stays until a provider that can store one lands -- the
		// columns that would carry it are already here (0054).
		writeError(w, r, http.StatusBadRequest, "no payment provider is connected, so a card cannot be stored yet")
		return
	case "invoice":
		yearlyTeam := cur.Plan == billing.PlanTeam && cur.Cycle == billing.CycleYearly
		if !yearlyTeam && cur.Plan != billing.PlanEnterprise {
			writeError(w, r, http.StatusConflict, "invoice billing is available on yearly Team and on Enterprise")
			return
		}
	default:
		writeError(w, r, http.StatusBadRequest, "payment_method_kind must be card, invoice or none")
		return
	}

	before, err := s.db.BillingDetails(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The details write and its audit row commit in one transaction; the Tx
	// core validates the payment-method kind and normalises the fields the
	// same way the public wrapper did.
	details := store.BillingDetails{
		LegalName: req.LegalName, GSTIN: req.GSTIN, InvoiceEmail: req.InvoiceEmail, PONumber: req.PONumber,
		PaymentMethodKind: req.PaymentMethodKind,
	}
	var after store.BillingDetails
	if err := s.db.InTenant(r.Context(), p.TenantID, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		after, err = s.db.SetBillingDetailsTx(ctx, tx, p.TenantID, details)
		if err != nil {
			return err
		}
		return s.auditInTx(ctx, tx, p, "billing.details_update", "tenant", p.TenantID.String(), map[string]any{
			"before": map[string]any{"details": detailsToJSON(before), "payment_method": before.PaymentMethodKind},
			"after":  map[string]any{"details": detailsToJSON(after), "payment_method": after.PaymentMethodKind},
		})
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"details": detailsToJSON(after),
		"payment_method": billingPaymentMethodJSON{
			Kind: after.PaymentMethodKind, CardLast4: after.CardLast4, CardExpiry: after.CardExpiry,
			Provider: s.billingProvider().Name(),
		},
	})
}

// handleListInvoices is the ledger, newest first.
func (s *Server) handleListInvoices(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	invoices, err := s.db.ListInvoices(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows := make([]invoiceJSON, 0, len(invoices))
	for _, inv := range invoices {
		rows = append(rows, invoiceToJSON(inv))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"invoices": rows})
}

// handleInvoicesCSV is the ledger as a file finance can reconcile against.
// Amounts are written in rupees with two decimals, not paise: the reader is
// a spreadsheet, and the integer-paise discipline is this product's, not
// theirs.
func (s *Server) handleInvoicesCSV(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	invoices, err := s.db.ListInvoices(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "billing.invoices_export", "tenant", p.TenantID.String(), map[string]any{"rows": len(invoices)})

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(
		`attachment; filename="invoices-%s.csv"`, time.Now().UTC().Format(time.DateOnly)))
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"number", "period_start", "period_end", "seats", "amount", "currency", "status", "issued_at"})
	for _, inv := range invoices {
		_ = cw.Write([]string{
			inv.Number,
			inv.PeriodStart.UTC().Format(time.DateOnly),
			inv.PeriodEnd.UTC().Format(time.DateOnly),
			strconv.Itoa(inv.Seats),
			fmt.Sprintf("%d.%02d", inv.AmountPaise/100, inv.AmountPaise%100),
			inv.Currency,
			inv.Status,
			inv.CreatedAt.UTC().Format(time.RFC3339),
		})
	}
	cw.Flush()
	if err := cw.Error(); err != nil {
		s.log.Error("invoice export failed mid-write", "err", err)
	}
}
