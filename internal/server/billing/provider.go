package billing

import (
	"context"
	"errors"

	"github.com/google/uuid"
)

// Invoice statuses, the invoices.status vocabulary.
const (
	InvoiceOpen     = "open"
	InvoicePaid     = "paid"
	InvoiceRefunded = "refunded"
	InvoiceTrial    = "trial"
)

// Webhook event kinds a processor reports back to the ledger. The strings are
// the vocabulary a provider's VerifyWebhook decodes and the API ingress
// (internal/server/api) switches on; Stripe's "invoice.payment_succeeded",
// "payment_intent.payment_failed" and "charge.refunded" map to the three
// here, PayPal's to the same three. Keeping the vocabulary this small is
// what lets the ledger's effect logic stay provider-agnostic: a provider
// decides what its callback MEANS, the interface fixes what it MAY mean.
const (
	EventChargeSucceeded = "charge.succeeded"
	EventChargeFailed    = "charge.failed"
	EventRefundIssued    = "refund.issued"
)

// Charge is what the ledger asks a provider to collect.
type Charge struct {
	TenantID    uuid.UUID
	AmountPaise int64
	Currency    string
	Description string
}

// Refund is what the ledger asks a provider to reverse. AmountPaise zero is
// the whole invoice; a partial refund is the number named. Reason is free
// text that the provider records on its side -- "duplicate charge", "the
// customer cancelled in the window", finance's call, not this ledger's.
type Refund struct {
	TenantID    uuid.UUID
	InvoiceID   uuid.UUID
	AmountPaise int64
	Reason      string
}

// Receipt is the provider's answer: the status the invoice should be
// recorded with, and the provider's own reference for it, if it has one.
// Reference is what a webhook later names the invoice with -- the ledger
// stores it on the invoice row and the ingress matches it back.
type Receipt struct {
	Status    string
	Reference string
}

// WebhookEvent is one verified callback, in this product's vocabulary
// rather than the processor's. A provider's VerifyWebhook owns the
// translation and the authentication; what it returns is already the
// answer to "what shall the ledger do about this". TenantID is the
// event's tenant -- a callback names it in the body, and the signature
// proves the body is the processor's and not somebody else's rewrite of
// it; that is the whole of the tenant boundary on this ingress, since a
// processor callback carries no session.
type WebhookEvent struct {
	TenantID    uuid.UUID
	Kind        string // EventChargeSucceeded, EventChargeFailed, EventRefundIssued
	AmountPaise int64
	Reference   string
}

// KnownEvent reports whether kind is one of the vocabulary's three.
func KnownEvent(kind string) bool {
	switch kind {
	case EventChargeSucceeded, EventChargeFailed, EventRefundIssued:
		return true
	}
	return false
}

// Provider is the seam a payment processor attaches to.
//
// Deliberately small. The ledger is this product's, not the processor's: an
// invoice row exists whether or not anybody collected it, so the only thing
// a provider is asked is "collect this, and tell me what state that leaves
// the invoice in". The other two questions a processor raises -- "undo this"
// and "what did you just tell me" -- are Refund and VerifyWebhook here, so
// a card gateway, when one is contracted, implements all three and the
// ledger, the sweep and the ingress do not change shape.
//
// No network, no SDK, no tokenised card anywhere in this interface: the
// card is the provider's, tokenised on its side. What the ledger keeps is a
// status and a reference, both plain text it already knows how to write.
//
// What a real provider looks like. The next concrete implementation slots in
// behind this interface without the ledger changing, and it is one package
// with exactly three method bodies:
//
//   - Stripe-shaped: a PaymentIntent (or a hosted checkout session) per
//     Charge, the card tokenised on Stripe's side and stored only as its
//     customer id, "X-Stripe-Signature" HMAC over the raw body in
//     VerifyWebhook (Stripe's own verification call, timestamp-tolerated),
//     and "invoice.payment_succeeded" / "payment_intent.payment_failed" /
//     "charge.refunded" mapping to the three event kinds above, the
//     charge id as the Reference. Refund is the stripe Charge.Refund
//     (or the intent's) on the stored id.
//   - PayPal-shaped: an Order + capture per Charge, the vaulted card on
//     PayPal's side, "PAYMENT-SAL2.SIGNATURE" verification, and the
//     PAYMENT.CAPTURE.COMPLETED / .FAILED / .REFUNDED notifications
//     mapping to the same three, the capture id as the Reference.
//
// Both carry the API key in the process environment the way DLP_SMTP_
// CREDENTIALS does, never in a row: card and key data are the
// processor's custody, and this ledger keeps a status and a number.
type Provider interface {
	// Name is what the console shows as the payment provider, so a tenant
	// reads "manual" rather than a logo for a gateway that is not there.
	Name() string
	// Charge collects, and says what state the invoice is left in.
	Charge(ctx context.Context, c Charge) (Receipt, error)
	// Refund reverses, and says what state the invoice is left in. A
	// provider that cannot refund (manual: finance marks the ledger) still
	// answers, with the honest answer for its kind.
	Refund(ctx context.Context, r Refund) (Receipt, error)
	// VerifyWebhook authenticates one callback and decodes it into the
	// ledger's vocabulary. raw is the body as received; headers is the
	// request's header set, because which header carries the signature is
	// the provider's to know (Stripe's "X-Stripe-Signature", the dry-run's
	// "X-Dataspace-Signature"). An error means "not accepted", and the
	// ingress says no more than that: which check failed is the provider's
	// log line, not the caller's.
	VerifyWebhook(raw []byte, headers map[string]string) (WebhookEvent, error)
}

// Manual is the only provider that ever collected nothing, and the default.
// An invoice it handles is recorded as open -- owed, to be settled by
// finance against the invoice number -- unless there is nothing to owe, in
// which case it is paid. It refuses webhooks: there is no processor whose
// callback could arrive, and accepting an unsigned one would be a back door
// into the ledger of a data protection product.
//
// It is a real provider rather than a nil check in the ledger so the code
// path an eventual gateway takes is already the one that runs.
type Manual struct{}

func (Manual) Name() string { return "manual" }

func (Manual) Charge(_ context.Context, c Charge) (Receipt, error) {
	if c.AmountPaise == 0 {
		return Receipt{Status: InvoicePaid}, nil
	}
	return Receipt{Status: InvoiceOpen}, nil
}

func (Manual) Refund(_ context.Context, r Refund) (Receipt, error) {
	if r.AmountPaise == 0 {
		return Receipt{Status: InvoicePaid}, nil
	}
	return Receipt{Status: InvoiceRefunded}, nil
}

func (Manual) VerifyWebhook(_ []byte, _ map[string]string) (WebhookEvent, error) {
	return WebhookEvent{}, errors.New("billing: manual provider receives no webhooks: nothing is connected that could send one")
}
