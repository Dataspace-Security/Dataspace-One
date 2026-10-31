package billing

// Resolution and metering: the pure core of the commercial model.
//
// Nothing here imports the store or the license package. It takes data -- an
// entitlement view, assignment rows, a scope -- and a PriceSource interface,
// and returns a decision or a set of invoice lines. That keeps it testable
// without a database and keeps the import graph acyclic: the store maps its
// rows into these shapes and the price source plugs in from the SaaS
// catalogue (feature_prices) or the on-prem licence grant.

// EntitlementView is what the resolver needs from a tenant's entitlement for
// one product: the set of features the tenant may use. The store's
// Entitlement maps into this (AllowedFeatures -> Allowed).
type EntitlementView struct {
	Product Product
	// Allowed is the set of features the tenant bought for this product.
	Allowed map[Feature]bool
}

// NewEntitlementView builds a view from a product and the raw allowed-feature
// strings a store row carries.
func NewEntitlementView(product Product, allowed []string) EntitlementView {
	set := make(map[Feature]bool, len(allowed))
	for _, f := range allowed {
		set[Feature(f)] = true
	}
	return EntitlementView{Product: product, Allowed: set}
}

// Assignment is one feature-on decision for a scope, the store's
// FeatureAssignment reduced to what resolution cares about.
type Assignment struct {
	Scope    string // "group" | "device"
	TargetID string
	Feature  Feature
	Enabled  bool
}

const (
	scopeGroup  = "group"
	scopeDevice = "device"
)

// KillSet is the platform-wide force-disable the superadmin plane controls: a
// set of (product, feature) pairs, plus whole products killed with the '*'
// sentinel, that resolve to off everywhere regardless of entitlement or
// assignment. It is plain data threaded into EffectiveFeatures the same way
// assignments and the entitlement view are -- resolution.go stays free of any
// store or license import. The concrete rows come from feature_kill_switches
// (store/platform.go); the api layer maps them into this shape.
type KillSet struct {
	// features is the set of individually killed (product, feature) pairs.
	features map[killKey]bool
	// products is the set of wholly killed products (the '*' sentinel).
	products map[Product]bool
}

type killKey struct {
	product Product
	feature Feature
}

// NewKillSet builds a kill set from raw (product, feature) pairs. A feature of
// "*" kills the whole product; any other value kills just that feature.
func NewKillSet(pairs map[Product][]Feature) KillSet {
	ks := KillSet{features: map[killKey]bool{}, products: map[Product]bool{}}
	for p, fs := range pairs {
		for _, f := range fs {
			if f == "*" {
				ks.products[p] = true
				continue
			}
			ks.features[killKey{product: p, feature: f}] = true
		}
	}
	return ks
}

// Killed reports whether a product's feature is force-disabled, either
// directly or because its whole product is killed. The zero KillSet (no rows)
// kills nothing, so a caller with no kill switches passes KillSet{} safely.
func (ks KillSet) Killed(product Product, f Feature) bool {
	if ks.products[product] {
		return true
	}
	return ks.features[killKey{product: product, feature: f}]
}

// EffectiveFeatures resolves what is actually on for one endpoint: the
// product's always-on defaults, plus every paid feature that is both
// ASSIGNED to this endpoint and ENTITLED to the tenant.
//
// Assignment is scoped. A row for this device overrides the row for its group
// for the same feature -- a device explicitly turned off stays off even when
// its group has the feature on, and a device explicitly turned on comes on
// even when its group does not. Only assignments naming this device or its
// group are consulted.
//
// A paid feature absent from the entitlement is never on, whatever the
// assignment says: you cannot switch on what you did not buy. Defaults are
// always on and are not gated by assignment or entitlement; they are also
// never metered (that is MeteringLines' concern, which skips them).
//
// A killed feature or product is the final word: it resolves to off even for a
// default and even when entitled and assigned, mirroring the enforcement kill
// switch but at feature/product granularity. The kill set is plain data (see
// KillSet) so this function keeps its no-store, no-license purity.
func EffectiveFeatures(ent EntitlementView, assignments []Assignment, kills KillSet, deviceID, groupID string) map[Feature]bool {
	out := map[Feature]bool{}

	// Defaults for the product are always on -- unless killed.
	for _, f := range DefaultFeatures(ent.Product) {
		out[f] = !kills.Killed(ent.Product, f)
	}

	// Collect this endpoint's assignments, device scope winning over group.
	// A later device row and an earlier group row for the same feature must
	// resolve to the device row regardless of slice order, so track which
	// features a device-scope row has already decided.
	decidedByDevice := map[Feature]bool{}
	group := map[Feature]bool{}
	for _, a := range assignments {
		switch a.Scope {
		case scopeDevice:
			if deviceID != "" && a.TargetID == deviceID {
				// A default is never reassignable; a paid feature is on only
				// when the device row says enabled AND the tenant is entitled
				// AND the feature is not killed.
				if !isDefault(ent.Product, a.Feature) {
					out[a.Feature] = a.Enabled && entitledPaid(ent, a.Feature) &&
						!kills.Killed(ent.Product, a.Feature)
					decidedByDevice[a.Feature] = true
				}
			}
		case scopeGroup:
			if groupID != "" && a.TargetID == groupID {
				group[a.Feature] = a.Enabled
			}
		}
	}

	// Apply group assignments only where the device did not decide.
	for f, on := range group {
		if decidedByDevice[f] {
			continue
		}
		if isDefault(ent.Product, f) {
			continue
		}
		out[f] = on && entitledPaid(ent, f) && !kills.Killed(ent.Product, f)
	}

	return out
}

// entitledPaid reports whether a paid feature is both owned by the view's
// product and present in the entitlement. A default is not gated here.
func entitledPaid(ent EntitlementView, f Feature) bool {
	if isDefault(ent.Product, f) {
		return true
	}
	if FeatureProduct(f) != ent.Product {
		return false
	}
	return ent.Allowed[f]
}

// isDefault reports whether a feature is one of a product's free, always-on
// defaults.
func isDefault(p Product, f Feature) bool {
	m, ok := catalogue[f]
	return ok && m.Product == p && !m.Paid
}

// SeatAccounting is per-product seat math, reusing SeatsLeft/NearCap/SeatStep
// so a product's seat page reads the same as the plan one. Limit is what the
// tenant bought (the entitlement's seats); Used is live endpoints -- DLP via
// store.SeatsInUse, patcher via store.PatcherSeatsInUse.
type SeatAccounting struct {
	Product Product
	Limit   int
	Used    int
}

// Left is seats remaining, never negative.
func (s SeatAccounting) Left() int { return SeatsLeft(s.Limit, s.Used) }

// NearCap reports whether the product is within NearCapSeats of its limit.
func (s SeatAccounting) NearCap() bool { return NearCap(s.Limit, s.Used) }

// Step is how many seats the "Add seats" button buys, the same step the plan
// page uses.
func (s SeatAccounting) Step() int { return SeatStep }

// InvoiceLine is one metered charge: a product's paid feature, how many
// distinct endpoints had it on, the per-endpoint price, and the product.
type InvoiceLine struct {
	Product           Product
	Feature           Feature
	DistinctEndpoints int
	UnitPaise         int64
	AmountPaise       int64
}

// PriceSource is the per-endpoint monthly price for a product's feature, in
// paise. SaaS implements it over feature_prices; on-prem over the licence
// grant. Defined here so resolution prices a line without importing the store
// or the license package -- the concrete on-prem source is wired after
// FEAT-003 adds license.Grant.
type PriceSource interface {
	UnitPaise(product Product, feature Feature) int64
}

// CataloguePrices is the fallback PriceSource: the placeholder paise written
// down in products.go. A live deployment uses the SaaS or on-prem source;
// this keeps metering working before one is wired and in tests.
type CataloguePrices struct{}

// UnitPaise returns the catalogue placeholder price.
func (CataloguePrices) UnitPaise(_ Product, feature Feature) int64 {
	return PlaceholderPaise(feature)
}

// MeteringLine builds one invoice line for a paid feature from its distinct
// endpoint count and a price source. AmountPaise is DistinctEndpoints *
// UnitPaise -- the one multiplication an invoice depends on.
func MeteringLine(src PriceSource, product Product, feature Feature, distinctEndpoints int) InvoiceLine {
	unit := src.UnitPaise(product, feature)
	return InvoiceLine{
		Product:           product,
		Feature:           feature,
		DistinctEndpoints: distinctEndpoints,
		UnitPaise:         unit,
		AmountPaise:       unit * int64(distinctEndpoints),
	}
}

// MeteringLines builds the invoice lines for a product: one per paid feature
// the tenant is entitled to, priced by src from its distinct endpoint count
// in counts. Defaults are skipped -- they are free and never metered -- and a
// feature the tenant is not entitled to is skipped even if it has a count.
// Lines come out in catalogue order so an invoice reads the same every time.
func MeteringLines(src PriceSource, ent EntitlementView, counts map[Feature]int) []InvoiceLine {
	out := []InvoiceLine{}
	for _, f := range PaidFeatures(ent.Product) {
		if !ent.Allowed[f] {
			continue
		}
		out = append(out, MeteringLine(src, ent.Product, f, counts[f]))
	}
	return out
}
