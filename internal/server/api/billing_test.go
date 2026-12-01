package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Billing and plan. The fixture has no owner -- every write it tests is an
// admin's -- and changing the plan is the one thing in this product an
// admin cannot do, so these tests mint one.

// billingFixture is newFixture plus an owner of tenant A, reachable as
// "token-a-owner". The verifier is a map, so a principal added after the
// server was built is seen by it.
func billingFixture(t *testing.T) *fixture {
	t.Helper()
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) {
		verifier = o.Auth.(stubVerifier)
	})
	owner, err := f.env.DB.CreateUser(t.Context(), store.User{
		TenantID: f.tenantA.ID, Email: "owner@alpha.example", Role: "owner",
	})
	if err != nil {
		t.Fatalf("create owner A: %v", err)
	}
	verifier["token-a-owner"] = tenancy.Principal{
		UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner",
	}
	return f
}

func (f *fixture) billing(t *testing.T, token string) map[string]any {
	t.Helper()
	rec := f.do(t, http.MethodGet, "/api/v1/billing", token)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /billing as %s: %d %s", token, rec.Code, rec.Body)
	}
	return decode(t, rec.Body)
}

func (f *fixture) upgradeToTeamYearly(t *testing.T) {
	t.Helper()
	rec := f.postJSON(t, "/api/v1/billing/plan", "token-a-owner", map[string]any{"plan": "team", "cycle": "yearly"})
	if rec.Code != http.StatusOK {
		t.Fatalf("upgrade: %d %s", rec.Code, rec.Body)
	}
}

func TestBillingStartsOnTrialWithTheFixtureDevice(t *testing.T) {
	f := billingFixture(t)
	body := f.billing(t, "token-a")

	if body["plan"] != "trial" || body["cycle"] != "monthly" || body["region"] != "ap-south-1" {
		t.Errorf("defaults = plan %v cycle %v region %v", body["plan"], body["cycle"], body["region"])
	}
	seats := body["seats"].(map[string]any)
	if seats["used"] != 1.0 || seats["limit"] != 25.0 || seats["left"] != 24.0 || seats["near_cap"] != false {
		t.Errorf("seats = %v, want 1 of 25 in use", seats)
	}
	if body["period_ends_at"] != nil || body["pending_plan"] != nil || body["cancel_at_period_end"] != false {
		t.Errorf("a trial has a period or a pending change: %v", body)
	}
	pm := body["payment_method"].(map[string]any)
	if pm["kind"] != "none" || pm["provider"] != "manual" {
		t.Errorf("payment method = %v, want none via the manual provider", pm)
	}
	if plans, _ := body["plans"].([]any); len(plans) != 3 {
		t.Errorf("catalogue has %d plans, want 3", len(plans))
	}
}

func TestBillingReadIsForAdminsAndAuditors(t *testing.T) {
	f := billingFixture(t)
	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-analyst", http.StatusForbidden},
		{"token-a-auditor", http.StatusOK},
		{"token-a", http.StatusOK},
		{"token-a-owner", http.StatusOK},
	} {
		for _, path := range []string{"/api/v1/billing", "/api/v1/billing/invoices", "/api/v1/billing/invoices.csv"} {
			if rec := f.do(t, http.MethodGet, path, tc.token); rec.Code != tc.want {
				t.Errorf("GET %s as %q = %d, want %d", path, tc.token, rec.Code, tc.want)
			}
		}
	}
}

func TestChangingThePlanIsTheOwnersAlone(t *testing.T) {
	f := billingFixture(t)
	body := map[string]any{"plan": "team", "cycle": "yearly"}
	for _, tc := range []struct {
		token string
		want  int
	}{
		{"", http.StatusUnauthorized},
		{"token-a-analyst", http.StatusForbidden},
		{"token-a-auditor", http.StatusForbidden},
		{"token-a", http.StatusForbidden},
		{"token-a-owner", http.StatusOK},
	} {
		if rec := f.postJSON(t, "/api/v1/billing/plan", tc.token, body); rec.Code != tc.want {
			t.Errorf("POST /billing/plan as %q = %d, want %d: %s", tc.token, rec.Code, tc.want, rec.Body)
		}
	}
	// Cancel and keep follow the same rule.
	if rec := f.postJSON(t, "/api/v1/billing/cancel", "token-a", map[string]any{"reason": "x"}); rec.Code != http.StatusForbidden {
		t.Errorf("admin cancel = %d, want 403", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/billing/keep", "token-a", nil); rec.Code != http.StatusForbidden {
		t.Errorf("admin keep = %d, want 403", rec.Code)
	}
}

func TestUpgradeAppliesNowAndIssuesAnInvoice(t *testing.T) {
	f := billingFixture(t)
	before := f.countAudit(t, "billing.plan_change")

	rec := f.postJSON(t, "/api/v1/billing/plan", "token-a-owner", map[string]any{"plan": "team", "cycle": "yearly"})
	if rec.Code != http.StatusOK {
		t.Fatalf("upgrade: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["plan"] != "team" || body["cycle"] != "yearly" || body["period_ends_at"] == nil {
		t.Errorf("after upgrade: plan %v cycle %v period %v", body["plan"], body["cycle"], body["period_ends_at"])
	}
	totals := body["totals"].(map[string]any)
	// 25 seats at Rs 92: Rs 2,300 a month, Rs 27,600 for the year.
	if totals["per_seat_paise"] != 9200.0 || totals["monthly_paise"] != 230000.0 || totals["period_paise"] != 2760000.0 {
		t.Errorf("totals = %v", totals)
	}

	if got := f.countAudit(t, "billing.plan_change") - before; got != 1 {
		t.Errorf("wrote %d billing.plan_change rows, want 1", got)
	}
	detail := f.lastAuditDetail(t, "billing.plan_change")
	if detail["from"] != "trial" || detail["to"] != "team" || detail["invoice"] != nil {
		t.Errorf("audit detail = %v", detail)
	}
	// The external charge now has its own audit row, written after the
	// plan-change transaction commits.
	if got := f.countAudit(t, "billing.invoice_issued"); got != 1 {
		t.Errorf("wrote %d billing.invoice_issued rows, want 1", got)
	}
	invDetail := f.lastAuditDetail(t, "billing.invoice_issued")
	if invDetail["invoice"] == nil || invDetail["amount_paise"] != 2760000.0 || invDetail["plan"] != "team" {
		t.Errorf("invoice_issued detail = %v", invDetail)
	}

	rec = f.do(t, http.MethodGet, "/api/v1/billing/invoices", "token-a-auditor")
	invoices := decode(t, rec.Body)["invoices"].([]any)
	if len(invoices) != 1 {
		t.Fatalf("got %d invoices, want 1", len(invoices))
	}
	inv := invoices[0].(map[string]any)
	number, _ := inv["number"].(string)
	if !strings.HasPrefix(number, "INV-") || !strings.HasSuffix(number, "-0001") {
		t.Errorf("invoice number %q, want INV-<year>-0001", number)
	}
	// The manual provider collects nothing, so the invoice is owed, not paid.
	if inv["status"] != "open" || inv["amount_paise"] != 2760000.0 || inv["seats"] != 25.0 {
		t.Errorf("invoice = %v", inv)
	}
	// The PDF is drawn from this row on request (GC11).
	pdfURL, _ := inv["pdf_url"].(string)
	if pdfURL != "/api/v1/billing/invoices/"+inv["id"].(string)+"/pdf" {
		t.Fatalf("pdf_url = %v", inv["pdf_url"])
	}
	rec = f.do(t, http.MethodGet, pdfURL, "token-a-auditor")
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/pdf" ||
		!strings.HasPrefix(rec.Body.String(), "%PDF-") || !strings.Contains(rec.Body.String(), number) ||
		!strings.Contains(rec.Body.String(), "INR 27,600.00") {
		t.Errorf("invoice PDF = %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec := f.do(t, http.MethodGet, pdfURL, "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("an analyst read an invoice PDF: %d", rec.Code)
	}
	if rec := f.do(t, http.MethodGet, pdfURL, "token-b"); rec.Code != http.StatusNotFound {
		t.Errorf("another tenant read the invoice PDF: %d", rec.Code)
	}

	// The next seat invoice is forecast from the plan: the same amount at
	// the end of this period.
	rec = f.do(t, http.MethodGet, "/api/v1/billing", "token-a-auditor")
	body = decode(t, rec.Body)
	next, _ := body["next_invoice"].(map[string]any)
	if next == nil || next["amount_paise"] != 2760000.0 || next["at"] != body["period_ends_at"] {
		t.Errorf("next_invoice = %v (period ends %v)", body["next_invoice"], body["period_ends_at"])
	}
}

func TestDowngradeIsScheduledForPeriodEnd(t *testing.T) {
	f := billingFixture(t)
	f.upgradeToTeamYearly(t)
	changes := f.countAudit(t, "billing.plan_change")

	rec := f.postJSON(t, "/api/v1/billing/plan", "token-a-owner", map[string]any{"plan": "starter", "cycle": "yearly"})
	if rec.Code != http.StatusOK {
		t.Fatalf("downgrade: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["plan"] != "team" || body["pending_plan"] != "starter" {
		t.Errorf("downgrade applied now: plan %v pending %v", body["plan"], body["pending_plan"])
	}
	if f.countAudit(t, "billing.plan_change") != changes {
		t.Error("a scheduled downgrade was audited as an applied change")
	}
	if f.countAudit(t, "billing.plan_schedule") != 1 {
		t.Error("the schedule was not audited")
	}
	// Still one invoice: nothing is charged for a change that has not happened.
	rec = f.do(t, http.MethodGet, "/api/v1/billing/invoices", "token-a")
	if n := len(decode(t, rec.Body)["invoices"].([]any)); n != 1 {
		t.Errorf("%d invoices after scheduling a downgrade, want 1", n)
	}
}

func TestPlanChangeRefusesWhatItCannotDo(t *testing.T) {
	f := billingFixture(t)
	f.upgradeToTeamYearly(t)

	for _, tc := range []struct {
		name string
		body map[string]any
		want int
	}{
		{"unknown plan", map[string]any{"plan": "gold"}, http.StatusBadRequest},
		{"unknown cycle", map[string]any{"plan": "starter", "cycle": "weekly"}, http.StatusBadRequest},
		{"same plan and cycle", map[string]any{"plan": "team", "cycle": "yearly"}, http.StatusConflict},
		{"shortening a paid year", map[string]any{"plan": "team", "cycle": "monthly"}, http.StatusConflict},
	} {
		if rec := f.postJSON(t, "/api/v1/billing/plan", "token-a-owner", tc.body); rec.Code != tc.want {
			t.Errorf("%s: %d, want %d: %s", tc.name, rec.Code, tc.want, rec.Body)
		}
	}

	// Enterprise has no price: the answer is a conversation, not a change.
	rec := f.postJSON(t, "/api/v1/billing/plan", "token-a-owner", map[string]any{"plan": "enterprise"})
	if rec.Code != http.StatusOK || decode(t, rec.Body)["result"] != "contact_sales" {
		t.Errorf("enterprise: %d %s", rec.Code, rec.Body)
	}
	if f.billing(t, "token-a")["plan"] != "team" {
		t.Error("asking about enterprise changed the plan")
	}
}

func TestAddingSeatsIsAnAdminsJobAndRespectsThePlanCap(t *testing.T) {
	f := billingFixture(t)

	if rec := f.postJSON(t, "/api/v1/billing/seats", "token-a-analyst", map[string]any{"add": 50}); rec.Code != http.StatusForbidden {
		t.Errorf("analyst added seats: %d", rec.Code)
	}
	if rec := f.postJSON(t, "/api/v1/billing/seats", "token-a", map[string]any{"add": 0}); rec.Code != http.StatusBadRequest {
		t.Errorf("adding zero seats: %d, want 400", rec.Code)
	}
	rec := f.postJSON(t, "/api/v1/billing/seats", "token-a", map[string]any{"add": 50})
	if rec.Code != http.StatusOK {
		t.Fatalf("add seats: %d %s", rec.Code, rec.Body)
	}
	if seats := decode(t, rec.Body)["seats"].(map[string]any); seats["limit"] != 75.0 {
		t.Errorf("limit after adding 50 = %v, want 75", seats["limit"])
	}
	if f.countAudit(t, "billing.seats_add") != 1 {
		t.Error("adding seats was not audited")
	}

	// Starter is capped at 50 devices, so 75 seats cannot move onto it
	// as-is; the upgrade path clamps, the add-seats path refuses.
	if rec := f.postJSON(t, "/api/v1/billing/plan", "token-a-owner", map[string]any{"plan": "starter"}); rec.Code != http.StatusOK {
		t.Fatalf("to starter: %d %s", rec.Code, rec.Body)
	}
	if seats := f.billing(t, "token-a")["seats"].(map[string]any); seats["limit"] != 50.0 {
		t.Errorf("starter seat limit = %v, want clamped to 50", seats["limit"])
	}
	if rec := f.postJSON(t, "/api/v1/billing/seats", "token-a", map[string]any{"add": 1}); rec.Code != http.StatusConflict {
		t.Errorf("adding past starter's cap: %d, want 409", rec.Code)
	}
}

func TestCancelRequiresAReasonAndEmailsOwners(t *testing.T) {
	f := billingFixture(t)

	// Nothing to cancel on a trial.
	if rec := f.postJSON(t, "/api/v1/billing/cancel", "token-a-owner", map[string]any{"reason": "moving"}); rec.Code != http.StatusConflict {
		t.Errorf("cancelling a trial: %d, want 409", rec.Code)
	}
	f.upgradeToTeamYearly(t)

	for _, body := range []map[string]any{{}, {"reason": ""}, {"reason": "   "}} {
		if rec := f.postJSON(t, "/api/v1/billing/cancel", "token-a-owner", body); rec.Code != http.StatusBadRequest {
			t.Errorf("cancel with %v: %d, want 400", body, rec.Code)
		}
	}
	if f.countAudit(t, "billing.cancel") != 0 {
		t.Fatal("a refused cancel was audited")
	}

	rec := f.postJSON(t, "/api/v1/billing/cancel", "token-a-owner", map[string]any{"reason": "Consolidating on another tool"})
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["billing"].(map[string]any)["cancel_at_period_end"] != true {
		t.Errorf("cancel_at_period_end not set: %v", body)
	}
	if body["notified"] != "1 owner(s) emailed" {
		t.Errorf("notified = %v", body["notified"])
	}
	if detail := f.lastAuditDetail(t, "billing.cancel"); detail["reason"] != "Consolidating on another tool" {
		t.Errorf("audit detail = %v", detail)
	}
	m, ok := f.mailer.last()
	if !ok || m.To != "owner@alpha.example" || !strings.Contains(m.Body, "Consolidating on another tool") {
		t.Errorf("owner email = %+v", m)
	}

	// Keep undoes it.
	if rec := f.postJSON(t, "/api/v1/billing/keep", "token-a-owner", nil); rec.Code != http.StatusOK {
		t.Fatalf("keep: %d %s", rec.Code, rec.Body)
	}
	if f.billing(t, "token-a")["cancel_at_period_end"] != false {
		t.Error("keep did not clear the cancellation")
	}
	if f.countAudit(t, "billing.keep") != 1 {
		t.Error("keep was not audited")
	}
	if rec := f.postJSON(t, "/api/v1/billing/keep", "token-a-owner", nil); rec.Code != http.StatusConflict {
		t.Errorf("keeping twice: %d, want 409", rec.Code)
	}
}

func TestCancelSaysWhenEmailIsNotConfigured(t *testing.T) {
	var verifier stubVerifier
	f := newFixtureWithOptions(t, func(o *api.Options) {
		verifier = o.Auth.(stubVerifier)
		o.Mailer = nil
	})
	owner, err := f.env.DB.CreateUser(t.Context(), store.User{TenantID: f.tenantA.ID, Email: "owner@alpha.example", Role: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	verifier["token-a-owner"] = tenancy.Principal{UserID: owner.ID, TenantID: f.tenantA.ID, Email: owner.Email, Role: "owner"}
	f.upgradeToTeamYearly(t)

	rec := f.postJSON(t, "/api/v1/billing/cancel", "token-a-owner", map[string]any{"reason": "budget"})
	if rec.Code != http.StatusOK {
		t.Fatalf("cancel: %d %s", rec.Code, rec.Body)
	}
	if got := decode(t, rec.Body)["notified"]; got != "email not configured" {
		t.Errorf("notified = %v, want the honest answer", got)
	}
}

func TestBillingDetailsRefuseACardAndGateInvoiceBilling(t *testing.T) {
	f := billingFixture(t)
	details := map[string]any{
		"legal_name": "Alpha Bank Limited", "gstin": "27aaaca1234f1za",
		"invoice_email": "accounts@alpha.example", "po_number": "PO-7",
	}

	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/billing/details", "token-a-auditor", details); rec.Code != http.StatusForbidden {
		t.Errorf("auditor saved details: %d", rec.Code)
	}
	// A malformed GSTIN, or one with a wrong check character, is refused:
	// it prints on a GST invoice and would cost the customer the credit.
	for _, bad := range []string{"QA-TEST", "27AAACA1234F1Z5"} {
		badDetails := map[string]any{"legal_name": "Alpha Bank Limited", "gstin": bad}
		if rec := f.sendJSON(t, http.MethodPut, "/api/v1/billing/details", "token-a", badDetails); rec.Code != http.StatusBadRequest {
			t.Errorf("GSTIN %q saved: %d", bad, rec.Code)
		}
	}
	rec := f.sendJSON(t, http.MethodPut, "/api/v1/billing/details", "token-a", details)
	if rec.Code != http.StatusOK {
		t.Fatalf("save: %d %s", rec.Code, rec.Body)
	}
	got := decode(t, rec.Body)["details"].(map[string]any)
	if got["gstin"] != "27AAACA1234F1ZA" || got["legal_name"] != "Alpha Bank Limited" {
		t.Errorf("saved details = %v", got)
	}
	if f.countAudit(t, "billing.details_update") != 1 {
		t.Error("saving details was not audited")
	}

	bad := map[string]any{"legal_name": "x", "invoice_email": "not-an-address"}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/billing/details", "token-a", bad); rec.Code != http.StatusBadRequest {
		t.Errorf("bad email: %d, want 400", rec.Code)
	}

	card := map[string]any{"legal_name": "x", "payment_method_kind": "card"}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/billing/details", "token-a", card); rec.Code != http.StatusBadRequest {
		t.Errorf("card without a provider: %d, want 400", rec.Code)
	}

	invoice := map[string]any{"legal_name": "x", "payment_method_kind": "invoice"}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/billing/details", "token-a", invoice); rec.Code != http.StatusConflict {
		t.Errorf("invoice billing on a trial: %d, want 409", rec.Code)
	}
	f.upgradeToTeamYearly(t)
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/billing/details", "token-a", invoice)
	if rec.Code != http.StatusOK {
		t.Fatalf("invoice billing on yearly team: %d %s", rec.Code, rec.Body)
	}
	if pm := f.billing(t, "token-a")["payment_method"].(map[string]any); pm["kind"] != "invoice" {
		t.Errorf("payment method = %v, want invoice", pm)
	}
}

func TestInvoicesCSVIsTheLedger(t *testing.T) {
	f := billingFixture(t)
	f.upgradeToTeamYearly(t)

	rec := f.do(t, http.MethodGet, "/api/v1/billing/invoices.csv", "token-a-auditor")
	if rec.Code != http.StatusOK {
		t.Fatalf("csv: %d %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
		t.Errorf("content type %q", ct)
	}
	lines := strings.Split(strings.TrimSpace(rec.Body.String()), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "number,period_start") {
		t.Fatalf("csv = %q", rec.Body.String())
	}
	if !strings.Contains(lines[1], ",25,27600.00,INR,open,") {
		t.Errorf("row = %q", lines[1])
	}
	if f.countAudit(t, "billing.invoices_export") != 1 {
		t.Error("the export was not audited")
	}
}

func TestBillingIsTenantScoped(t *testing.T) {
	f := billingFixture(t)
	f.upgradeToTeamYearly(t)
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/billing/details", "token-a",
		map[string]any{"legal_name": "Alpha Bank Limited"}); rec.Code != http.StatusOK {
		t.Fatalf("details: %d", rec.Code)
	}

	b := f.billing(t, "token-b")
	if b["plan"] != "trial" {
		t.Errorf("tenant B is on %v, which is tenant A's plan", b["plan"])
	}
	if d := b["details"].(map[string]any); d["legal_name"] != "" {
		t.Errorf("tenant B sees legal name %v, which is tenant A's", d["legal_name"])
	}
	rec := f.do(t, http.MethodGet, "/api/v1/billing/invoices", "token-b")
	if n := len(decode(t, rec.Body)["invoices"].([]any)); n != 0 {
		t.Errorf("tenant B sees %d of tenant A's invoices", n)
	}
}

func TestATrialConvertsToThePlanItWasStartedFor(t *testing.T) {
	f := billingFixture(t)
	ctx := t.Context()

	// What sign-up leaves behind: plan = trial, the chosen plan pending.
	cur, err := f.env.DB.BillingState(ctx, f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	team := "team"
	cur.PendingPlan = &team
	if err := f.env.DB.SetBillingState(ctx, f.tenantA.ID, cur); err != nil {
		t.Fatal(err)
	}

	body := f.billing(t, "token-a")
	if body["plan"] != "trial" || body["trial_of"] != "team" || body["pending_plan"] != nil {
		t.Fatalf("on trial: plan %v trial_of %v pending_plan %v, want trial of team with nothing pending",
			body["plan"], body["trial_of"], body["pending_plan"])
	}

	// Choosing the trialled plan converts rather than answering "already
	// on that plan".
	rec := f.postJSON(t, "/api/v1/billing/plan", "token-a-owner", map[string]any{"plan": "team", "cycle": "monthly"})
	if rec.Code != http.StatusOK {
		t.Fatalf("convert: %d %s", rec.Code, rec.Body)
	}
	body = decode(t, rec.Body)
	if body["plan"] != "team" || body["trial_of"] != nil || body["pending_plan"] != nil || body["period_ends_at"] == nil {
		t.Errorf("after converting: plan %v trial_of %v pending %v period_ends_at %v",
			body["plan"], body["trial_of"], body["pending_plan"], body["period_ends_at"])
	}
	if f.countAudit(t, "billing.plan_change") != 1 {
		t.Error("the conversion was not audited as a plan change")
	}
	if detail := f.lastAuditDetail(t, "billing.plan_change"); detail["from"] != "trial" || detail["to"] != "team" || detail["trial_of"] != "team" {
		t.Errorf("audit detail = %v", detail)
	}
	changes, err := f.env.DB.ListPlanChanges(ctx, f.tenantA.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].FromPlan != "trial" || changes[0].ToPlan != "team" || changes[0].Reason != "trial converted" {
		t.Errorf("plan history = %+v", changes)
	}
}

// An owner whose trial has ended pays from the read-only console and must be
// let back in at once, not when the account-state cache next expires. With
// the cache at its production setting, the first read primes it with
// trial_ended; the plan change has to drop it.
func TestPayingForAnEndedTrialUnlocksTheConsoleAtOnce(t *testing.T) {
	f := billingFixture(t)
	ended := time.Now().Add(-time.Hour)
	if err := f.env.DB.SetTenantPlan(t.Context(), f.tenantA.ID, "trial", &ended); err != nil {
		t.Fatal(err)
	}
	if body := decode(t, f.do(t, http.MethodGet, "/api/v1/account", "token-a-owner").Body); body["mode"] != "trial_ended" {
		t.Fatalf("before paying: mode = %v, want trial_ended", body["mode"])
	}

	f.upgradeToTeamYearly(t)

	body := decode(t, f.do(t, http.MethodGet, "/api/v1/account", "token-a-owner").Body)
	if body["write_allowed"] != true || body["plan"] != "team" {
		t.Errorf("after paying: mode %v plan %v write_allowed %v, want team and writable",
			body["mode"], body["plan"], body["write_allowed"])
	}
}
