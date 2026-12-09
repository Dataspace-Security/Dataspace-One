package billing

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/license"
)

func TestEditionsAreBundlesBelowTheirParts(t *testing.T) {
	es := Editions()
	if len(es) != 3 {
		t.Fatalf("editions = %d", len(es))
	}
	for _, e := range es {
		if e.PricePaise <= 0 || e.PricePaise >= e.SumOfPartsPaise {
			t.Errorf("%s: price %d should be positive and below the sum of its parts %d", e.SKU, e.PricePaise, e.SumOfPartsPaise)
		}
		// The SKUs are the licence's: one name for one thing on-prem and SaaS.
		want := license.EditionProducts[e.SKU]
		if len(want) != len(e.Products) {
			t.Errorf("%s: products %v, licence says %v", e.SKU, e.Products, want)
		}
		for i := range want {
			if string(e.Products[i]) != want[i] {
				t.Errorf("%s: products %v, licence says %v", e.SKU, e.Products, want)
			}
		}
	}
}

func TestUnifiedIsTheOnlyEditionWithCrossModuleFeatures(t *testing.T) {
	has := func(sku string, f Feature) bool {
		for _, g := range EditionFeatures(sku) {
			if g == f {
				return true
			}
		}
		return false
	}
	if !has(EditionUnified, FeatureUnifiedRisk) || has(EditionDLP, FeatureUnifiedRisk) || has(EditionPatchVulnerability, FeatureUnifiedRisk) {
		t.Fatal("unified_risk must be Unified only")
	}
	if !has(EditionPatchVulnerability, FeatureRiskRanking) || !has(EditionUnified, FeatureEDM) || has(EditionDLP, FeatureStagedRollout) {
		t.Fatal("edition features do not follow their products")
	}
	if p, ok := EditionMonthlyPaise(EditionUnified, 100); !ok || p != 1_500_000 {
		t.Fatalf("unified for 100 endpoints = %d", p)
	}
	if _, ok := EditionMonthlyPaise("gold", 1); ok {
		t.Fatal("unknown SKU priced")
	}
}

func TestVulnerabilityIsAProduct(t *testing.T) {
	if !ValidProduct("vulnerability") || ValidProduct("antivirus") {
		t.Fatal("ValidProduct")
	}
	if FeatureProduct(FeatureRiskRanking) != ProductVulnerability || !IsPaid(FeatureVulnSLA) || IsPaid(FeatureVulnInventory) {
		t.Fatal("vulnerability catalogue")
	}
}
