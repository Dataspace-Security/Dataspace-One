package compliance

// Internal test: it reads the unexported catalogue, which is the point --
// these are the checks that keep the reference data and the code in step.

import (
	"strings"
	"testing"
)

// TestEveryMappingNamesARealProbe is the reason the catalogue is Go and not
// rows.
//
// A control mapped to a probe that does not exist would show a blank column in
// the console, and a blank column on a compliance page reads as passing. As
// data this drift is invisible until an auditor asks; as code it fails here.
func TestEveryMappingNamesARealProbe(t *testing.T) {
	known := map[string]bool{}
	for _, id := range probeIDsForTest() {
		known[id] = true
	}

	for _, fw := range catalogue {
		for _, c := range fw.Controls {
			for _, id := range c.Probes {
				if !known[id] {
					t.Errorf("%s %s maps to probe %q, which no probe implements. "+
						"Either implement it or drop the mapping -- a control evidenced "+
						"by nothing must not render as satisfied.", fw.ID, c.Ref, id)
				}
			}
		}
	}
}

// The converse: a probe nobody cites is dead weight that still costs a query on
// every page load.
func TestEveryProbeIsCitedByAControl(t *testing.T) {
	cited := map[string]bool{}
	for _, id := range neededProbes() {
		cited[id] = true
	}

	for _, id := range probeIDsForTest() {
		if !cited[id] {
			t.Errorf("probe %q is implemented but no control cites it; it runs on every "+
				"evaluation and changes nothing", id)
		}
	}
}

// A control with no probes is a deliberate statement that the product cannot
// see it. One with probes but no severity is an oversight -- the remediation
// list orders by severity, and an empty one sorts to the bottom silently.
func TestEveryControlIsWellFormed(t *testing.T) {
	valid := map[Severity]bool{
		SeverityCritical: true, SeverityHigh: true,
		SeverityMedium: true, SeverityLow: true,
	}

	seen := map[string]bool{}
	for _, fw := range catalogue {
		if fw.ID == "" || fw.Name == "" || fw.Authority == "" {
			t.Errorf("framework %+v is missing an id, name or authority", fw)
		}
		if seen[fw.ID] {
			t.Errorf("two frameworks share the id %q", fw.ID)
		}
		seen[fw.ID] = true

		refs := map[string]int{}
		for _, c := range fw.Controls {
			refs[c.Ref]++
			if c.Ref == "" || c.Title == "" || c.Requirement == "" {
				t.Errorf("%s has a control missing its ref, title or requirement: %+v", fw.ID, c)
			}
			if !valid[c.Severity] {
				t.Errorf("%s %s has severity %q", fw.ID, c.Ref, c.Severity)
			}
			// A control the product cannot evidence must say why. Otherwise a
			// reader sees "manual" with no explanation and assumes it is an
			// omission rather than a boundary.
			if len(c.Probes) == 0 && strings.TrimSpace(c.Note) == "" {
				t.Errorf("%s %s maps to no probe and carries no note explaining why",
					fw.ID, c.Ref)
			}
		}
		for ref, n := range refs {
			if n > 1 {
				t.Errorf("%s cites %s %d times", fw.ID, ref, n)
			}
		}
	}
}

// TestTheCatalogueCoversTheMarket. The roadmap names the frameworks this is
// built for, and shipping a Compliance Center that silently omits RBI or DPDP
// would be the feature failing at its one commercial purpose.
func TestTheCatalogueCoversTheMarket(t *testing.T) {
	want := []string{"dpdp", "rbi-csf", "cert-in", "sebi-cscrf", "irdai-ics", "iso-27001", "pci-dss", "gdpr", "ccpa", "lgpd", "hipaa", "soc2", "pfrda", "patch-controls", "nist-csf", "cis-controls"}
	have := map[string]bool{}
	for _, fw := range catalogue {
		have[fw.ID] = true
	}
	for _, id := range want {
		if !have[id] {
			t.Errorf("the catalogue has no %q framework", id)
		}
	}
}

// probeIDsForTest lists the ids the real registry would hold. Built from the
// same constructor the server uses, with a nil store: only ID() is called, and
// a probe whose ID() touched the database would be doing something strange.
func probeIDsForTest() []string {
	var ids []string
	for _, p := range StoreProbes(nil, nil, nil, nil) {
		ids = append(ids, p.ID())
	}
	return ids
}
