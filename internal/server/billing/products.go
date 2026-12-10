package billing

import "time"

// The product catalogue: which product owns a feature, whether that feature
// is paid or a free default, and a placeholder price in paise.
//
// This is the metadata the commercial core resolves against -- the authority
// a tenant's entitlement is checked against and the sheet metering prices a
// line from when no live price source is wired. The paise here mirror the
// seed in migrations/0069_feature_catalogue.sql; the running price for a SaaS
// deployment comes from the feature_prices table, and on-prem from the
// licence grant, through the PriceSource seam in resolution.go. These are the
// fallback, not the source of truth once a deployment is live.
//
// Kept out of entitlements.go so that file stays the plan catalogue it was:
// the existing exported names there (Allows, EffectivePlan, RequiredPlan,
// Includes, RetentionCapDays, CappedRetentionDays, AllFeatures, FeatureNames)
// are unchanged by anything in this file.

// Product is one of the billed products a deployment sells.
type Product string

const (
	// ProductDLP is the DLP control plane: the features gated by the plan
	// catalogue (ai_prompt, edm, siem, ticketing, sso) plus the commercial
	// additions (discovery, long_retention).
	ProductDLP Product = "dlp"
	// ProductPatcher is the absorbed offline-patcher domain.
	ProductPatcher Product = "patcher"
	// ProductVulnerability is vulnerability management as its own product
	// line (PRD 47, migration 0594): CVE exposure, risk ranking, remediation
	// SLAs and exceptions.
	ProductVulnerability Product = "vulnerability"
)

// Products lists every product, in display order.
func Products() []Product {
	return []Product{ProductDLP, ProductPatcher, ProductVulnerability}
}

// ValidProduct reports whether p names a product.
func ValidProduct(p string) bool {
	for _, q := range Products() {
		if string(q) == p {
			return true
		}
	}
	return false
}

// Vulnerability features.
const (
	// FeatureVulnInventory is the free default: which CVEs affect which
	// devices, from the patch catalogue and the KEV list.
	FeatureVulnInventory Feature = "vuln_inventory"
	// FeatureRiskRanking ranks exposure by CVSS, EPSS, KEV and asset
	// criticality (PRD 9.3).
	FeatureRiskRanking Feature = "risk_ranking"
	// FeatureVulnSLA tracks time-to-remediate against per-severity targets.
	FeatureVulnSLA Feature = "vuln_sla"
	// FeatureVulnExceptions records risk acceptances and compensating
	// controls with an expiry.
	FeatureVulnExceptions Feature = "vuln_exceptions"
)

// The paid-feature constants the commercial core adds. The plan-era DLP
// features (FeatureAIPrompt, FeatureEDM, FeatureSIEM, FeatureTicketing,
// FeatureSSO) stay in entitlements.go; these are the new per-product ones.
const (
	// DLP additions.
	FeatureDiscovery     Feature = "discovery"
	FeatureLongRetention Feature = "long_retention"
	// Patcher additions.
	FeatureStagedRollout       Feature = "staged_rollout"
	FeatureMultiOS             Feature = "multi_os"
	FeatureAutoApprove         Feature = "auto_approve"
	FeatureComplianceReporting Feature = "compliance_reporting"
	FeatureAirgapMultiMachine  Feature = "airgap_multi_machine"
)

// FeatureMeta is one row of the product catalogue: the product that owns a
// feature, whether it is paid, and the placeholder per-endpoint monthly
// price in paise.
type FeatureMeta struct {
	Product          Product
	Paid             bool
	PlaceholderPaise int64
}

// catalogue maps every feature to its owning product and price. The paid
// prices mirror migrations/0069_feature_catalogue.sql; defaults are free and
// never metered. A feature absent here has no owning product and no price.
var catalogue = map[Feature]FeatureMeta{
	// DLP defaults: always on, free, never metered.
	FeatureDLPCore: {Product: ProductDLP, Paid: false, PlaceholderPaise: 0},
	// DLP paid features.
	FeatureAIPrompt:      {Product: ProductDLP, Paid: true, PlaceholderPaise: 2000},
	FeatureEDM:           {Product: ProductDLP, Paid: true, PlaceholderPaise: 2000},
	FeatureSIEM:          {Product: ProductDLP, Paid: true, PlaceholderPaise: 1500},
	FeatureSSO:           {Product: ProductDLP, Paid: true, PlaceholderPaise: 1000},
	FeatureTicketing:     {Product: ProductDLP, Paid: true, PlaceholderPaise: 1000},
	FeatureDiscovery:     {Product: ProductDLP, Paid: true, PlaceholderPaise: 1500},
	FeatureLongRetention: {Product: ProductDLP, Paid: true, PlaceholderPaise: 1000},
	// Patcher defaults: always on, free, never metered.
	FeaturePatcherInventory: {Product: ProductPatcher, Paid: false, PlaceholderPaise: 0},
	FeatureManualApproval:   {Product: ProductPatcher, Paid: false, PlaceholderPaise: 0},
	FeatureWindows:          {Product: ProductPatcher, Paid: false, PlaceholderPaise: 0},
	// Patcher paid features.
	FeatureStagedRollout:       {Product: ProductPatcher, Paid: true, PlaceholderPaise: 1500},
	FeatureMultiOS:             {Product: ProductPatcher, Paid: true, PlaceholderPaise: 1500},
	FeatureAutoApprove:         {Product: ProductPatcher, Paid: true, PlaceholderPaise: 1000},
	FeatureComplianceReporting: {Product: ProductPatcher, Paid: true, PlaceholderPaise: 1000},
	FeatureAirgapMultiMachine:  {Product: ProductPatcher, Paid: true, PlaceholderPaise: 1000},
	// Vulnerability: mirrors migrations/0594_vulnerability_product.sql.
	FeatureVulnInventory:  {Product: ProductVulnerability, Paid: false, PlaceholderPaise: 0},
	FeatureRiskRanking:    {Product: ProductVulnerability, Paid: true, PlaceholderPaise: 1000},
	FeatureVulnSLA:        {Product: ProductVulnerability, Paid: true, PlaceholderPaise: 800},
	FeatureVulnExceptions: {Product: ProductVulnerability, Paid: true, PlaceholderPaise: 700},
}

// The default (free, always-on) feature constants. These are what every
// tenant of a product gets before buying anything; they mirror the
// is_default rows in migrations/0069_feature_catalogue.sql.
const (
	FeatureDLPCore          Feature = "core"
	FeaturePatcherInventory Feature = "inventory"
	FeatureManualApproval   Feature = "manual_approval"
	FeatureWindows          Feature = "windows"
)

// catalogueOrder is the stable order the catalogue helpers list features in,
// so PaidFeatures and DefaultFeatures are deterministic (a map is not). It
// lists every feature in the catalogue, grouped by product.
var catalogueOrder = []Feature{
	FeatureDLPCore,
	FeatureAIPrompt, FeatureEDM, FeatureSIEM, FeatureSSO, FeatureTicketing,
	FeatureDiscovery, FeatureLongRetention,
	FeaturePatcherInventory, FeatureManualApproval, FeatureWindows,
	FeatureStagedRollout, FeatureMultiOS, FeatureAutoApprove,
	FeatureComplianceReporting, FeatureAirgapMultiMachine,
	FeatureVulnInventory, FeatureRiskRanking, FeatureVulnSLA, FeatureVulnExceptions,
}

// FeatureProduct is the product that owns a feature, or the empty Product for
// one not in the catalogue.
func FeatureProduct(f Feature) Product {
	return catalogue[f].Product
}

// IsPaid reports whether a feature is billed. A default or unknown feature is
// not paid.
func IsPaid(f Feature) bool {
	return catalogue[f].Paid
}

// PlaceholderPaise is the fallback per-endpoint monthly price for a feature
// in paise, 0 for a default or unknown feature.
func PlaceholderPaise(f Feature) int64 {
	return catalogue[f].PlaceholderPaise
}

// PaidFeatures lists a product's paid features in catalogue order.
func PaidFeatures(p Product) []Feature {
	out := []Feature{}
	for _, f := range catalogueOrder {
		m := catalogue[f]
		if m.Product == p && m.Paid {
			out = append(out, f)
		}
	}
	return out
}

// DefaultFeatures lists a product's free, always-on features in catalogue
// order -- what a tenant has before buying anything.
func DefaultFeatures(p Product) []Feature {
	out := []Feature{}
	for _, f := range catalogueOrder {
		m := catalogue[f]
		if m.Product == p && !m.Paid {
			out = append(out, f)
		}
	}
	return out
}

// TrialActive reports whether a workspace is on a trial that has not ended.
// A trial with no recorded end is not active: the overlay below must never
// outlive a trial because a date is missing.
func TrialActive(plan string, trialEndsAt *time.Time, now time.Time) bool {
	return plan == PlanTrial && trialEndsAt != nil && now.Before(*trialEndsAt)
}

// TrialAllowed is what a trial may use of a product: everything it already
// holds plus every paid feature the product has. A trial is for finding out
// whether the product is worth buying, so it sees all of it.
//
// It is a read-time overlay and nothing is stored: the day the trial ends, or
// the plan changes, the extra features stop resolving without anything having
// to be revoked, and nothing granted here can be invoiced, because the invoice
// and the usage page read the stored entitlement and not this.
func TrialAllowed(product Product, existing []string) []string {
	seen := make(map[string]bool, len(existing))
	out := make([]string, 0, len(existing)+8)
	for _, f := range existing {
		if !seen[f] {
			seen[f] = true
			out = append(out, f)
		}
	}
	for _, f := range PaidFeatures(product) {
		if !seen[string(f)] {
			seen[string(f)] = true
			out = append(out, string(f))
		}
	}
	return out
}
