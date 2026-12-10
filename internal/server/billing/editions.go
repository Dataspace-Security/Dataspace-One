package billing

// Editions (PRD 47): the SKUs the products are sold as.
//
// A product is a set of features (products.go); an edition is what a
// customer buys: one or more products at one per-endpoint price, plus -- for
// Unified -- the cross-module features that only exist when DLP and Patch &
// Vulnerability run on the same endpoints and the same console. The edition
// price is a bundle price, below the sum of the products' paid features, and
// both are shown so the saving is visible rather than asserted.
//
// The names match internal/license (EditionDLP and so on), so an on-prem
// licence and a SaaS subscription describe the same thing.

// Edition SKUs.
const (
	EditionDLP                = "dlp"
	EditionPatchVulnerability = "patch_vulnerability"
	EditionUnified            = "unified"
)

// Cross-module features: only in an edition carrying both DLP and Patch &
// Vulnerability, because each reads the other's data.
const (
	// FeatureUnifiedRisk scores each device on its sensitive-data findings
	// and its unpatched, exploitable vulnerabilities together.
	FeatureUnifiedRisk Feature = "unified_risk"
	// FeatureSensitiveFirstPatching orders patch rollouts and vulnerability
	// SLAs by how much sensitive data a device holds.
	FeatureSensitiveFirstPatching Feature = "sensitive_first_patching"
	// FeatureExposureIncidents raises a DLP incident's severity when the
	// device it happened on has a known-exploited vulnerability open.
	FeatureExposureIncidents Feature = "exposure_aware_incidents"
)

// EditionInfo is one SKU.
type EditionInfo struct {
	SKU         string    `json:"sku"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	Products    []Product `json:"products"`
	// CrossModule are the features only this edition has.
	CrossModule []Feature `json:"cross_module_features"`
	// PricePaise is the per-endpoint monthly list price of the edition,
	// every paid feature of its products included.
	PricePaise int64 `json:"price_paise"`
	// SumOfPartsPaise is what the same paid features cost bought one by one
	// at the placeholder prices, for the saving the console shows.
	SumOfPartsPaise int64 `json:"sum_of_parts_paise"`
}

var editions = []EditionInfo{
	{
		SKU: EditionDLP, Name: "DLP",
		Description: "Data loss prevention: discovery, classification, endpoint, email and cloud controls, incidents and insider risk.",
		Products:    []Product{ProductDLP},
		PricePaise:  9000,
	},
	{
		SKU: EditionPatchVulnerability, Name: "Patch & Vulnerability",
		Description: "Patch management for every OS with staged rollout, plus vulnerability exposure, risk ranking, SLAs and exceptions.",
		Products:    []Product{ProductPatcher, ProductVulnerability},
		PricePaise:  7500,
	},
	{
		SKU: EditionUnified, Name: "Unified",
		Description: "DLP and Patch & Vulnerability on one agent and one console, with risk that joins sensitive data to exploitable exposure.",
		Products:    []Product{ProductDLP, ProductPatcher, ProductVulnerability},
		CrossModule: []Feature{FeatureUnifiedRisk, FeatureSensitiveFirstPatching, FeatureExposureIncidents},
		PricePaise:  15000,
	},
}

// Editions lists every SKU with its sum-of-parts price filled in.
func Editions() []EditionInfo {
	out := make([]EditionInfo, len(editions))
	for i, e := range editions {
		e.Products = append([]Product(nil), e.Products...)
		e.CrossModule = append([]Feature(nil), e.CrossModule...)
		for _, p := range e.Products {
			for _, f := range PaidFeatures(p) {
				e.SumOfPartsPaise += PlaceholderPaise(f)
			}
		}
		out[i] = e
	}
	return out
}

// EditionBySKU finds one edition.
func EditionBySKU(sku string) (EditionInfo, bool) {
	for _, e := range Editions() {
		if e.SKU == sku {
			return e, true
		}
	}
	return EditionInfo{}, false
}

// EditionFeatures is everything an edition includes: every feature, paid
// and default, of its products, and its cross-module features.
func EditionFeatures(sku string) []Feature {
	e, ok := EditionBySKU(sku)
	if !ok {
		return nil
	}
	var out []Feature
	for _, p := range e.Products {
		out = append(out, DefaultFeatures(p)...)
		out = append(out, PaidFeatures(p)...)
	}
	return append(out, e.CrossModule...)
}

// EditionMonthlyPaise is the edition's monthly price for a number of
// endpoints.
func EditionMonthlyPaise(sku string, endpoints int) (int64, bool) {
	e, ok := EditionBySKU(sku)
	if !ok || endpoints < 0 {
		return 0, false
	}
	return e.PricePaise * int64(endpoints), true
}
