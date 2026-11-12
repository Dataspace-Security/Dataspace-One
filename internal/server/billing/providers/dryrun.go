// Package providers is the default payment provider behind the billing seam:
// a dry-run implementation that records what it would collect, not the money
// itself.
//
// It is the honest middle state of the commercial core. There is no contracted
// gateway, so nothing here sends a card over the wire or holds credentials.
// What it does is the shape the real provider will take -- the same
// billing.Provider interface a Stripe- or PayPal-backed type will implement --
// with the network swapped for a deterministic simulation that a test can drive
// and a deployment can run for real: every charge produces a reference the
// ledger stores on the invoice, and every webhook event it accepts is one it
// signed itself, so the ingress path a live gateway takes is already exercised
// end to end, just without a bank.
//
// Wiring is done where the other integrations are (cmd/dssone-server): the
// selector in New reads the deployment's choice and builds the provider; this
// file has no configuration of its own, so nothing in the SaaS path reaches
// for the network.

package providers

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync/atomic"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/billing"
)

// Options tunes one dry-run provider. Every field is optional and zero is a
// fully working default: the behaviour that collects, refunds, and accepts its
// own webhooks.
type Options struct {
	// SimulateChargeFailure makes Charge report the failure a live gateway
	// would when a card is declined, so the dunning path (charge.failed ->
	// past_due -> ... -> service_stopped) is reachable in a test without a
	// bank. The ledger still records the open invoice; the provider just
	// answers "the collection did not go through".
	SimulateChargeFailure bool
	// WebhookSecret, when non-empty, is the HMAC key the ingress and this
	// provider share for webhook events. A live deployment sets it; a test
	// that drives VerifyWebhook by hand sets the same value. Empty means the
	// provider will not accept any webhook: a dry-run that signs nothing and
	// verifies nothing is a back door, so the default refuses rather than
	// guess.
	WebhookSecret string
	// ReferencePrefix namespaces the references this provider mints, so a
	// deployment that flips between providers keeps its ledger readable
	// ("dryrun-42" says what collected it without a second lookup).
	ReferencePrefix string
}

// DryRun is the provider. It is safe for concurrent use: the reference counter
// is the only shared state and it is an atomic.
type DryRun struct {
	opts    Options
	prefix  string
	counter atomic.Int64
}

// New builds the default dry-run provider the way the other integrations are
// built at startup: one selector, and the deployment's choice fills in the
// options. An empty prefix becomes "dryrun".
func New(opts Options) *DryRun {
	if opts.ReferencePrefix == "" {
		opts.ReferencePrefix = "dryrun"
	}
	return &DryRun{opts: opts, prefix: opts.ReferencePrefix}
}

// Name is what the console shows: "dry-run", so a tenant reads the honest
// state -- a real gateway is not connected, the ledger is simulated -- rather
// than a brand that would imply a collection happened.
func (p *DryRun) Name() string { return "dry-run" }

// nextReference mints the next reference for this provider: prefix-<n>. The
// counter starts at 1 so the first charge of a process is prefix-1, which a
// test can assert without knowing how many ran before it.
func (p *DryRun) nextReference(kind string) string {
	n := p.counter.Add(1)
	if kind == "" {
		return fmt.Sprintf("%s-%d", p.prefix, n)
	}
	return fmt.Sprintf("%s-%s-%d", p.prefix, kind, n)
}

// Charge simulates collecting the amount. It records what it would have
// collected by returning a reference, and says the invoice is paid -- which is
// the whole of the simulation: the ledger gets a reference to keep and a
// status to write, and no money moved. When SimulateChargeFailure is set it
// reports the collection did not go through, which is the input the dunning
// machine runs on.
func (p *DryRun) Charge(_ context.Context, c billing.Charge) (billing.Receipt, error) {
	if p.opts.SimulateChargeFailure {
		return billing.Receipt{}, fmt.Errorf("providers: dry-run simulates a declined charge for %d paise", c.AmountPaise)
	}
	// A zero-amount charge is paid by the ledger's own rule (nothing owed), so
	// a reference is minted for it too: the ledger stores what "collected" it,
	// and "nothing" is a reference like any other.
	return billing.Receipt{Status: billing.InvoicePaid, Reference: p.nextReference("")}, nil
}

// Refund simulates reversing a charge and returns the reference the reversal
// stands under. A dry-run refund cannot fail the way a real one can (a
// gateway refusing a second refund on an already-refunded charge), so the only
// error is a nil receiver, which the ledger guards against.
func (p *DryRun) Refund(_ context.Context, r billing.Refund) (billing.Receipt, error) {
	return billing.Receipt{Status: billing.InvoiceRefunded, Reference: p.nextReference("r")}, nil
}

// WebhookBody is the JSON a signed webhook carries, in the ledger's own
// vocabulary. A real provider's callback decodes to this; the dry-run one is
// the one the ingress tests produce.
type WebhookBody struct {
	Kind        string `json:"kind"`
	Tenant      string `json:"tenant"`
	Reference   string `json:"reference"`
	AmountPaise int64  `json:"amount_paise"`
}

// VerifyWebhook authenticates one callback against this provider's key and
// decodes it into the ledger's event. Two refusals, each an error: a body
// that is not the event shape, and a signature that does not match the key
// (or a key that was never configured). The headers map carries
// "X-Dataspace-Signature" as the hex HMAC-SHA256 of the raw body.
func (p *DryRun) VerifyWebhook(raw []byte, headers map[string]string) (billing.WebhookEvent, error) {
	if p.opts.WebhookSecret == "" {
		return billing.WebhookEvent{}, fmt.Errorf("providers: dry-run has no webhook key, so no callback is accepted")
	}
	sig, ok := headers["X-Dataspace-Signature"]
	if !ok {
		return billing.WebhookEvent{}, fmt.Errorf("providers: callback carries no X-Dataspace-Signature")
	}
	want := p.sign(raw)
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return billing.WebhookEvent{}, fmt.Errorf("providers: callback signature does not match")
	}

	var body WebhookBody
	if err := json.Unmarshal(raw, &body); err != nil {
		return billing.WebhookEvent{}, fmt.Errorf("providers: callback body is not an event: %w", err)
	}
	if !billing.KnownEvent(body.Kind) {
		return billing.WebhookEvent{}, fmt.Errorf("providers: callback event %q is not in the ledger's vocabulary", body.Kind)
	}
	// The tenant is named in the body and proven by the signature, which is
	// the whole of the boundary on a callback that carries no session.
	tenantID, err := uuidFrom(body.Tenant)
	if err != nil {
		return billing.WebhookEvent{}, err
	}
	return billing.WebhookEvent{
		TenantID:    tenantID,
		Kind:        body.Kind,
		Reference:   body.Reference,
		AmountPaise: body.AmountPaise,
	}, nil
}

// sign is the HMAC the ingress (or a test) recomputes to accept a body.
func (p *DryRun) sign(raw []byte) string {
	mac := hmac.New(sha256.New, []byte(p.opts.WebhookSecret))
	mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

// uuidFrom is the one place this package meets a tenant id: the body names it
// as the string the ledger prints, and a reference that does not resolve is a
// dropped event, not a 500. Kept as a named helper so a malformed tenant is
// a checkable error, not a zero uuid silently applied to the wrong tenant.
func uuidFrom(s string) (uuid.UUID, error) {
	id, err := uuid.Parse(s)
	if err != nil {
		return uuid.Nil, fmt.Errorf("providers: callback tenant %q is not an id: %w", s, err)
	}
	return id, nil
}
