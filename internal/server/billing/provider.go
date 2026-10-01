package billing

import (
	"context"

	"github.com/google/uuid"
)

// Invoice statuses, the invoices.status vocabulary.
const (
	InvoiceOpen     = "open"
	InvoicePaid     = "paid"
	InvoiceRefunded = "refunded"
	InvoiceTrial    = "trial"
)

// Charge is what the ledger asks a provider to collect.
type Charge struct {
	TenantID    uuid.UUID
	AmountPaise int64
	Currency    string
	Description string
}

// Receipt is the provider's answer: the status the invoice should be
// recorded with, and the provider's own reference for it, if it has one.
type Receipt struct {
	Status    string
	Reference string
}

// Provider is the seam a payment processor attaches to.
//
// Deliberately small. The ledger is this product's, not the processor's: an
// invoice row exists whether or not anybody collected it, so the only thing
// a provider is asked is "collect this, and tell me what state that leaves
// the invoice in". Tokenising a card, webhooks for a failed charge, refunds
// -- each arrives with the processor that needs it, as a method here and a
// migration beside it, not as a column written speculatively now.
type Provider interface {
	// Name is what the console shows as the payment provider, so a tenant
	// reads "manual" rather than a logo for a gateway that is not there.
	Name() string
	Charge(ctx context.Context, c Charge) (Receipt, error)
}

// Manual is the only provider today, and it collects nothing. An invoice it
// handles is recorded as open -- owed, to be settled by finance against the
// invoice number -- unless there is nothing to owe, in which case it is paid.
//
// This is the honest state of the product: there is no payment processor,
// and nothing here pretends to have charged a card. It is a real provider
// rather than a nil check in the ledger so the code path an eventual
// gateway takes is already the one that runs.
type Manual struct{}

func (Manual) Name() string { return "manual" }

func (Manual) Charge(_ context.Context, c Charge) (Receipt, error) {
	if c.AmountPaise == 0 {
		return Receipt{Status: InvoicePaid}, nil
	}
	return Receipt{Status: InvoiceOpen}, nil
}
