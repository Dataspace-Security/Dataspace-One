package license_test

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/license"
)

// PRD 47: a Unified licence must carry a grant for every product it names,
// and vulnerability is a product a grant can be for.
func TestV2EditionMustMatchItsGrants(t *testing.T) {
	l := validV2()
	l.Edition = license.EditionUnified
	if err := l.Validate(); err == nil {
		t.Fatal("a unified licence with only a DLP grant must not validate")
	}
	base := l.Grants[0]
	for _, p := range []string{license.ProductPatcher, license.ProductVulnerability} {
		g := base
		g.Product = p
		g.PaidFeatures = []string{}
		l.Grants = append(l.Grants, g)
	}
	if err := l.Validate(); err != nil {
		t.Fatalf("unified with all three grants: %v", err)
	}
	pub, priv := keypair(t)
	token, err := license.SignV2(priv, l)
	if err != nil {
		t.Fatal(err)
	}
	got, err := license.ParseV2(pub, token)
	if err != nil || got.Edition != license.EditionUnified || len(got.Grants) != 3 {
		t.Fatalf("round trip: %+v %v", got, err)
	}

	l.Edition = "platinum"
	if err := l.Validate(); err == nil {
		t.Fatal("an unknown edition must not validate")
	}
}
