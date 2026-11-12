package providers

import (
	"fmt"

	"github.com/dataspace-security/dssone/internal/server/billing"
)

// The provider kinds a deployment can run, and the concrete type each names.
// The strings are what -payment-provider takes and what the ledger prints
// when it records a receipt, so they are part of the operator's interface,
// not just of this package.
const (
	// KindManual is the "collects nothing" provider in billing itself: an
	// invoice is recorded as owed and finance settles it. The default, and the
	// only one a deployment with no configured gateway must run.
	KindManual = "manual"
	// KindDryRun is the simulated collector in this package: the same seam a
	// real gateway takes, with the network swapped for a deterministic
	// reference so the whole path -- charge, refund, webhook ingress -- runs
	// without a bank.
	KindDryRun = "dryrun"
)

// ErrUnknownKind is what Select returns for a kind no concrete provider
// implements. The caller (main.go) falls back to the manual provider and logs
// it, so an operator who types "-payment-provider stripe" before a Stripe type
// exists gets a loud warning, not a silent no-op that looks like money moved.
var ErrUnknownKind = fmt.Errorf("providers: unknown provider kind")

// Kinds lists every kind Select accepts, in the order the console offers them.
// The console's payment-method picker reads this so a tenant cannot be shown a
// button for a provider that does not exist.
func Kinds() []string { return []string{KindManual, KindDryRun} }

// Select builds the billing.Provider a deployment runs on from its kind and
// the options that kind needs. Manual takes no options -- it has nothing to
// configure, which is the point of it being the default.
func Select(kind string, opts Options) (billing.Provider, error) {
	switch kind {
	case "", KindManual:
		return billing.Manual{}, nil
	case KindDryRun:
		return New(opts), nil
	default:
		return nil, fmt.Errorf("%w: %q (known: %v)", ErrUnknownKind, kind, Kinds())
	}
}
