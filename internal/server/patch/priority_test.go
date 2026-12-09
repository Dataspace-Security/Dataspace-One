package patch

import (
	"context"
	"testing"
	"time"
)

func ptr(v float64) *float64 { return &v }

func TestPriorityScoreParts(t *testing.T) {
	// Everything at its ceiling: 100.
	full := UpdateRow{KEV: []KEVEntry{{CVE: "CVE-1"}}, CVSS: ptr(10), EPSS: ptr(1), Missing: 5000}
	if got, f := priorityScore(full, 4); got != 100 || f.KEV != 30 || f.CVSS != 25 || f.EPSS != 20 || f.Criticality != 15 || f.Breadth != 10 {
		t.Fatalf("full = %d %+v", got, f)
	}
	// Nothing missing: no asset or breadth part, severity stands in for CVSS.
	none := UpdateRow{Severity: "critical"}
	if got, f := priorityScore(none, 0); got != 22 || !f.CVSSFromSeverity || f.Criticality != 0 || f.Breadth != 0 || f.Asset != "" {
		t.Fatalf("nothing missing = %d %+v", got, f)
	}
	// One device with no criticality set counts as medium: 6 + 1 breadth.
	one := UpdateRow{CVSS: ptr(5), Missing: 1}
	if got, f := priorityScore(one, 0); got != 20 || f.Asset != "medium" || f.Criticality != 6 || f.Breadth != 1 {
		t.Fatalf("one device = %d %+v", got, f)
	}
	// Out-of-range inputs are clamped, never scored past the ceiling.
	if got, f := priorityScore(UpdateRow{CVSS: ptr(14), EPSS: ptr(3)}, 0); got != 45 || f.CVSS != 25 || f.EPSS != 20 {
		t.Fatalf("clamped = %d %+v", got, f)
	}
}

// TestComputeStateRanksByPriority: after known-exploited rows, a higher
// EPSS and a more critical device missing the patch rank first, even when
// the vendor severity says otherwise.
func TestComputeStateRanksByPriority(t *testing.T) {
	now := liveNow
	crit := winEndpoint("db", nil, now.Add(-time.Hour))
	crit.Inventory = kbInv("KB0")
	crit.Criticality = "critical"
	low := winEndpoint("kiosk", nil, now.Add(-time.Hour))
	low.Inventory = kbInv("KB0")
	low.Criticality = "low"

	kev := kbPkg("kev", "KB1", "moderate", "approved")
	sev := kbPkg("severe", "KB2", "critical", "approved")
	likely := kbPkg("likely", "KB3", "important", "approved")
	st := computeState(stateInput{
		now:       now,
		endpoints: []Endpoint{crit, low},
		packages:  []Package{sev, likely, kev},
		cves:      map[string][]string{"kev": {"CVE-K"}, "severe": {"CVE-S"}, "likely": {"CVE-L"}},
		kev:       map[string]KEVEntry{"CVE-K": {CVE: "CVE-K", DueDate: "2026-12-30"}},
		scores: map[string]CVEScore{
			"CVE-S": {CVE: "CVE-S", CVSS: 9.8, HasCVSS: true, EPSS: 0.01, HasEPSS: true},
			"CVE-L": {CVE: "CVE-L", CVSS: 8.8, HasCVSS: true, EPSS: 0.95, HasEPSS: true},
		},
	})
	var order []string
	for _, u := range st.Updates {
		order = append(order, u.PackageID)
	}
	if len(order) != 3 || order[0] != "kev" || order[1] != "likely" || order[2] != "severe" {
		t.Fatalf("order = %v", order)
	}
	for _, u := range st.Updates {
		if u.PriorityFactors.Asset != "critical" || u.PriorityFactors.Criticality != 15 {
			t.Fatalf("%s factors = %+v (the critical device misses every patch)", u.PackageID, u.PriorityFactors)
		}
		if u.Priority <= 0 {
			t.Fatalf("%s has no priority", u.PackageID)
		}
	}
}

// TestPriorityUsesStoredCriticality is DB-backed: the criticality an
// operator sets on an endpoint reaches the priority score.
func TestPriorityUsesStoredCriticality(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	dev := f.device(t, "ledger", 4, "")
	f.sync(t, dev, "KB0000001")
	f.pkg(t, "p-crit", "KB7001", "moderate", "approved", liveNow)

	before, err := f.s.PatchState(ctx, f.tenant, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(before.Updates) != 1 || before.Updates[0].PriorityFactors.Asset != "medium" {
		t.Fatalf("before = %+v", before.Updates)
	}
	crit := "critical"
	if _, err := f.s.BulkUpdateEndpointMeta(ctx, f.tenant, "user:ops@example.test", []string{dev.String()}, EndpointMetaInput{Criticality: &crit}); err != nil {
		t.Fatal(err)
	}
	after, err := f.s.PatchState(ctx, f.tenant, "")
	if err != nil {
		t.Fatal(err)
	}
	u := after.Updates[0]
	if u.PriorityFactors.Asset != "critical" || u.Priority <= before.Updates[0].Priority {
		t.Fatalf("after = %d %+v, before %d", u.Priority, u.PriorityFactors, before.Updates[0].Priority)
	}
}
