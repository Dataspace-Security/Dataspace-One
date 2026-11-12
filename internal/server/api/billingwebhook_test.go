package api_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/billing/providers"
	"github.com/dataspace-security/dssone/internal/server/store"
)

// The provider side of the ledger: the ingress a payment processor posts
// to, and the summary the dashboards read. Both run against the dry-run
// provider, for the reason its package comment gives -- the same path a
// live gateway takes, exercised without a bank.

const webhookTestKey = "test-webhook-key"

// signWebhookBody is the test-side copy of the gateway's signature: the
// shared HMAC over the raw body, in the header the provider knows to
// verify. Same algorithm and header as the provider's own sign, so two
// copies agreeing is exactly the property VerifyWebhook buys.
func signWebhookBody(t *testing.T, secret string, raw []byte) string {
	t.Helper()
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

type webhookBody struct {
	Kind        string `json:"kind"`
	Tenant      string `json:"tenant"`
	Reference   string `json:"reference"`
	AmountPaise int64  `json:"amount_paise"`
}

// postWebhook posts a body to the ingress exactly the way a processor
// would: the raw JSON and its signature header, no session. The ingress is
// the one unauthenticated route in the billing surface, and the signature
// is the whole of its authentication.
func (f *fixture) postWebhook(t *testing.T, body webhookBody, secret string) *httptest.ResponseRecorder {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/billing/webhook", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Dataspace-Signature", signWebhookBody(t, secret, raw))
	rec := httptest.NewRecorder()
	f.server.ServeHTTP(rec, req)
	return rec
}

func webhookFixture(t *testing.T) *fixture {
	t.Helper()
	// A dry-run provider with a key: the deployment that simulates a
	// gateway, which is the only one that accepts callbacks.
	var provider *providers.DryRun
	f := newFixtureWithOptions(t, func(o *api.Options) {
		provider = providers.New(providers.Options{WebhookSecret: webhookTestKey})
		o.PaymentProvider = provider
	})
	return f
}

func TestWebhookMovesTheDunningClock(t *testing.T) {
	f := webhookFixture(t)
	ctx := context.Background()

	// An invoice with a provider reference: the only thing the callback
	// carries that belongs to the ledger, and the one it names the invoice
	// by.
	inv, err := f.env.DB.IssueInvoice(ctx, f.tenantA.ID, store.Invoice{
		PeriodStart: parseTimeForTests(t, "2026-08-01T00:00:00Z"), PeriodEnd: parseTimeForTests(t, "2026-09-01T00:00:00Z"),
		Seats: 25, AmountPaise: 2750_00, Status: "open", Reference: "dryrun-1",
	})
	if err != nil {
		t.Fatalf("issue invoice: %v", err)
	}

	// A failed charge: the clock starts, the record is written, and the
	// invoice the event names keeps its open state (a failed collection
	// does not pay it).
	rec := f.postWebhook(t, webhookBody{
		Kind: "charge.failed", Tenant: f.tenantA.ID.String(),
		Reference: inv.Reference, AmountPaise: inv.AmountPaise,
	}, webhookTestKey)
	if rec.Code != http.StatusOK {
		t.Fatalf("failed charge: %d %s", rec.Code, rec.Body)
	}
	state, err := f.env.DB.BillingState(ctx, f.tenantA.ID)
	if err != nil {
		t.Fatalf("billing state: %v", err)
	}
	if state.PaymentFailedAt == nil || state.DunningState != "past_due" || state.DunningStateAt == nil {
		t.Errorf("after the failure: clock %v record %s at %v, want started with the machine's answer recorded",
			state.PaymentFailedAt, state.DunningState, state.DunningStateAt)
	}
	// The tenant B's clock: the callback names its tenant, and RLS keeps
	// the write to that one, so the other ledger is untouched.
	other, _ := f.env.DB.BillingState(ctx, f.tenantB.ID)
	if other.PaymentFailedAt != nil || other.DunningState != "current" {
		t.Errorf("tenant B's clock moved by A's callback: %v %s", other.PaymentFailedAt, other.DunningState)
	}

	// A successful charge: the clock and the record clear together, and the
	// invoice the event names is paid under the reference that proved it.
	rec = f.postWebhook(t, webhookBody{
		Kind: "charge.succeeded", Tenant: f.tenantA.ID.String(),
		Reference: inv.Reference, AmountPaise: inv.AmountPaise,
	}, webhookTestKey)
	if rec.Code != http.StatusOK {
		t.Fatalf("success: %d %s", rec.Code, rec.Body)
	}
	state, _ = f.env.DB.BillingState(ctx, f.tenantA.ID)
	if state.PaymentFailedAt != nil || state.DunningState != "current" || state.DunningStateAt != nil {
		t.Errorf("after the success: clock %v record %s at %v, want cleared together",
			state.PaymentFailedAt, state.DunningState, state.DunningStateAt)
	}
	paid, err := f.env.DB.FindInvoiceByReference(ctx, f.tenantA.ID, "dryrun-1")
	if err != nil || paid.Status != "paid" {
		t.Errorf("the invoice the event named = %+v, %v; want paid", paid, err)
	}
}

func TestWebhookRefusesWhatTheKeyDidNotSign(t *testing.T) {
	f := webhookFixture(t)
	body := webhookBody{Kind: "charge.failed", Tenant: f.tenantA.ID.String(), Reference: "dryrun-1"}

	// The key that never configured: a dry-run without a key refuses every
	// callback, for the reason its own Options say -- a signature check
	// with no shared key is no check at all.
	plain := f.postWebhook(t, body, "")
	if plain.Code != http.StatusBadRequest {
		t.Errorf("an event signed with the wrong key = %d, want 400 (the ingress refused it)", plain.Code)
	}

	// A key nobody shares: signed, but by a secret the provider does not
	// hold, so the body is not the provider's and not somebody's rewrite
	// of it.
	if rec := f.postWebhook(t, body, "attacker-key"); rec.Code != http.StatusBadRequest {
		t.Errorf("an event signed with a key the provider does not hold = %d, want 400", rec.Code)
	}

	// And the refusal moved nothing: the ingress refuses before it acts,
	// so a forged callback cannot start a tenant's dunning clock.
	state, _ := f.env.DB.BillingState(context.Background(), f.tenantA.ID)
	if state.PaymentFailedAt != nil || state.DunningState != "current" {
		t.Errorf("a refused callback moved the clock: %v %s", state.PaymentFailedAt, state.DunningState)
	}
}

func TestBillingSummaryIsTheDashboardsPage(t *testing.T) {
	f := webhookFixture(t)

	// The ledger's data as a page: who collects, the machine's live answer
	// beside the last record, this period's meters, and the newest
	// invoices with their lines -- the "why that number" detail a tenant
	// or an auditor asks for.
	rec := f.do(t, http.MethodGet, "/api/v1/billing/summary", "token-a")
	if rec.Code != http.StatusOK {
		t.Fatalf("summary as admin: %d %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if body["provider"] != "dry-run" {
		t.Errorf("provider = %v, want the deployment's choice 'dry-run'", body["provider"])
	}
	dunning := body["dunning"].(map[string]any)
	if dunning["state"] != "current" || dunning["recorded_state"] != "current" {
		t.Errorf("dunning = %v, want the machine's live answer and its record, both current", dunning)
	}
	if _, ok := body["metering"].(map[string]any)["lines"]; !ok {
		t.Error("the summary carries no metering lines; the page has nothing to draw")
	}
	if invoices, _ := body["invoices"].([]any); len(invoices) != 0 {
		t.Errorf("a tenant with no ledger shows %d invoices", len(invoices))
	}

	// The read is the auditor's: the ledger's standing, not an analyst's.
	if rec := f.do(t, http.MethodGet, "/api/v1/billing/summary", "token-a-analyst"); rec.Code != http.StatusForbidden {
		t.Errorf("summary as analyst = %d, want 403 (the ledger's read)", rec.Code)
	}
}

// parseTimeForTests is the ledger's periods in a fixed shape: the invoice
// number counts per tenant per calendar year, and a year with no midnight
// to stand on would count its first invoice into the wrong year's
// sequence.
func parseTimeForTests(t *testing.T, s string) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339, s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return v
}
