package compliance

import "testing"

func TestEveryProbeHasEvidenceLinks(t *testing.T) {
	for _, id := range probeIDsForTest() {
		if len(ProbeLinks(id)) == 0 {
			t.Errorf("probe %q has no evidence link; a pack could not point an auditor at its figures", id)
		}
	}
}

func TestControlLinksAreTheUnionOfItsProbes(t *testing.T) {
	c := Control{Probes: []string{"fleet_reporting", "fleet_delivery"}}
	ls := ControlLinks(c)
	seen := map[EvidenceLink]int{}
	for _, l := range ls {
		seen[l]++
	}
	for l, n := range seen {
		if n != 1 {
			t.Errorf("%+v listed %d times", l, n)
		}
	}
	if ls[0].Report != "agent_health" || len(ls) != 5 {
		t.Fatalf("links = %+v", ls)
	}
	if ControlLinksByRef("no-such-framework") != nil {
		t.Fatal("unknown framework has links")
	}
	if got := ControlLinksByRef("nist-csf")["PR.PS-04"]; len(got) == 0 {
		t.Fatal("NIST CSF PR.PS-04 has no links")
	}
	if got := linkLine([]EvidenceLink{{Report: "x", Title: "X"}, {Path: "/audit", Title: "Audit log"}}); got != "X (Reports), Audit log (/audit)" {
		t.Fatalf("line = %q", got)
	}
}
