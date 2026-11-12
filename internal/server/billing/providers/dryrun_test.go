package providers_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/billing/providers"
	"github.com/google/uuid"
)

// The dry-run provider is the default a deployment runs when no gateway is
// contracted: it must be fully testable without a bank, so every behaviour a
// real provider gives the ledger is asserted here against the simulation,
// not against a network that is not there.

// sign is the test-side copy of the provider's HMAC, the way a gateway's
// customer would sign a callback with the shared key: same algorithm, same
// header, so the two agreeing is exactly the property VerifyWebhook buys.
func sign(secret string, raw []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

func signedBody(t *testing.T, secret string, body providers.WebhookBody) ([]byte, map[string]string) {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal webhook body: %v", err)
	}
	return raw, map[string]string{"X-Dataspace-Signature": sign(secret, raw)}
}

func TestDryRunChargesRecordWhatWouldBeCollected(t *testing.T) {
	p := providers.New(providers.Options{})
	tenant := uuid.New()

	// A real amount: paid, and a reference the ledger stores on the invoice.
	rec, err := p.Charge(context.Background(), billing.Charge{TenantID: tenant, AmountPaise: 110_0000})
	if err != nil {
		t.Fatalf("charge: %v", err)
	}
	if rec.Status != billing.InvoicePaid || rec.Reference == "" {
		t.Errorf("charge receipt = %+v, want paid with a reference", rec)
	}

	// The reference is unique per call: two charges of the same amount are
	// still two collections, and the ledger's "which one did that webhook
	// mean" depends on it.
	again, _ := p.Charge(context.Background(), billing.Charge{TenantID: tenant, AmountPaise: 110_0000})
	if again.Reference == rec.Reference {
		t.Errorf("two charges minted the same reference %s", rec.Reference)
	}

	// Nothing owed: paid with a reference for "nothing", for the reason
	// the provider's own Charge gives.
	zero, err := p.Charge(context.Background(), billing.Charge{})
	if err != nil || zero.Status != billing.InvoicePaid {
		t.Errorf("zero-amount charge = %+v, %v; want paid", zero, err)
	}
}

func TestDryRunSimulatesADeclinedCharge(t *testing.T) {
	p := providers.New(providers.Options{SimulateChargeFailure: true})
	if _, err := p.Charge(context.Background(), billing.Charge{AmountPaise: 50_00}); err == nil {
		t.Error("a simulated decline did not report the collection did not go through")
	}
}

func TestDryRunRefundsRecordTheReversal(t *testing.T) {
	p := providers.New(providers.Options{})
	tenant := uuid.New()
	rec, err := p.Refund(context.Background(), billing.Refund{
		TenantID: tenant, InvoiceID: uuid.New(), AmountPaise: 110_0000, Reason: "duplicate charge",
	})
	if err != nil {
		t.Fatalf("refund: %v", err)
	}
	if rec.Status != billing.InvoiceRefunded || rec.Reference == "" {
		t.Errorf("refund receipt = %+v, want refunded with a reference", rec)
	}
}

func TestDryRunAcceptsOnlyItsOwnSignedEvents(t *testing.T) {
	secret := "shared-key"
	tenant := uuid.New()
	p := providers.New(providers.Options{WebhookSecret: secret})

	raw, headers := signedBody(t, secret, providers.WebhookBody{
		Kind: billing.EventChargeFailed, Tenant: tenant.String(),
		Reference: "dryrun-7", AmountPaise: 110_0000,
	})
	ev, err := p.VerifyWebhook(raw, headers)
	if err != nil {
		t.Fatalf("a correctly signed event was refused: %v", err)
	}
	if ev.TenantID != tenant || ev.Kind != billing.EventChargeFailed || ev.Reference != "dryrun-7" || ev.AmountPaise != 110_0000 {
		t.Errorf("event = %+v, want the body the signature proved", ev)
	}

	// Wrong key: the body is not the provider's, and a rewrite of it is a
	// back door into a data protection product's ledger, so it is refused.
	if _, err := p.VerifyWebhook(raw, map[string]string{"X-Dataspace-Signature": sign("attacker", raw)}); err == nil {
		t.Error("an event signed with another key was accepted")
	}
	// No signature header at all.
	if _, err := p.VerifyWebhook(raw, nil); err == nil {
		t.Error("an unsigned event was accepted")
	}
	// A kind outside the ledger's vocabulary: even signed, it has no
	// meaning here.
	unknown, _ := signedBody(t, secret, providers.WebhookBody{
		Kind: "card.expires_soon", Tenant: tenant.String(),
	})
	if _, err := p.VerifyWebhook(unknown, map[string]string{"X-Dataspace-Signature": sign(secret, unknown)}); err == nil {
		t.Error("an event outside the vocabulary was accepted")
	}
	// A body that is not the event shape.
	if _, err := p.VerifyWebhook([]byte("not json"), map[string]string{"X-Dataspace-Signature": sign(secret, []byte("not json"))}); err == nil {
		t.Error("a malformed body was accepted")
	}
}

func TestDryRunWithoutAKeyRefusesEveryCallback(t *testing.T) {
	// No key is a valid configuration, it just means nothing is accepted:
	// a dry-run that signs nothing and verifies nothing is a back door.
	p := providers.New(providers.Options{})
	raw, _ := json.Marshal(providers.WebhookBody{Kind: billing.EventChargeSucceeded, Tenant: uuid.NewString()})
	if _, err := p.VerifyWebhook(raw, map[string]string{"X-Dataspace-Signature": "whatever"}); err == nil {
		t.Error("a provider with no key accepted a callback")
	}
}

func TestSelectBuildsTheNamedKind(t *testing.T) {
	if p, err := providers.Select("manual", providers.Options{}); err != nil {
		t.Fatalf("manual: %v", err)
	} else if p.Name() != "manual" {
		t.Errorf("manual provider = %q", p.Name())
	}
	// The empty kind is the manual default: a deployment that never
	// configured a gateway runs the path that records, not the path that
	// simulates.
	if p, err := providers.Select("", providers.Options{}); err != nil || p.Name() != "manual" {
		t.Errorf("empty kind = %v, %v; want the manual default", p.Name(), err)
	}
	if p, err := providers.Select("dryrun", providers.Options{WebhookSecret: "k"}); err != nil || p.Name() != "dry-run" {
		t.Errorf("dryrun provider = %v, %v", p.Name(), err)
	}
	if _, err := providers.Select("stripe", providers.Options{}); err == nil {
		t.Error("a kind no concrete provider implements was not refused")
	}
	if len(providers.Kinds()) != 2 {
		t.Errorf("Kinds() = %v", providers.Kinds())
	}
}
