package patch

import (
	"math"
	"strings"
)

// The patch priority score (PRD 9.3).
//
// One number from 0 to 100 that says which needed patch to put in front of
// an operator first. It is the sum of five parts, each with a fixed ceiling,
// so a reader can always see why a patch scored what it did (the parts travel
// with the row as PriorityFactors and the console shows them):
//
//	known exploited (CISA KEV)      30  any CVE the package fixes is in the KEV list
//	CVSS base score                 25  cvss / 10 * 25, for the package's highest-scored CVE;
//	                                    with no imported CVSS the vendor severity stands in:
//	                                    critical 22, important 16, moderate 9, low 3, unrated 6
//	EPSS probability                20  epss * 20 (the 30-day exploitation probability, 0..1)
//	asset criticality               15  the most critical device still missing it:
//	                                    critical 15, high 10, medium 6, low 2;
//	                                    a device with no criticality set counts as medium
//	exposure breadth                10  how many devices miss it, on a log scale:
//	                                    10 * log10(1 + missing) / 3, so 1 device is 1,
//	                                    10 devices 3.5, 100 devices 6.7, 1,000 or more 10
//
// A patch no device is missing has no asset or breadth part: nothing is
// exposed. The score is rounded to a whole number.
//
// Order on the Patches page: known-exploited rows still come first, earliest
// CISA due date first, because a KEV due date is a deadline and not a weight;
// then by this score, highest first; then the older tie-breakers (severity,
// devices missing, title). The console can re-sort by the score.

// Priority weights: the ceiling of each part.
const (
	priorityKEV         = 30.0
	priorityCVSS        = 25.0
	priorityEPSS        = 20.0
	priorityCriticality = 15.0
	priorityBreadth     = 10.0
)

// PriorityFactors is how a row's priority score was made: each part's points.
type PriorityFactors struct {
	KEV         float64 `json:"kev"`
	CVSS        float64 `json:"cvss"`
	EPSS        float64 `json:"epss"`
	Criticality float64 `json:"criticality"`
	Breadth     float64 `json:"breadth"`
	// CVSSFromSeverity: no CVSS was imported for the package's CVEs, so the
	// vendor severity stood in for it.
	CVSSFromSeverity bool `json:"cvss_from_severity,omitempty"`
	// Asset is the criticality of the most critical device missing the
	// patch ("" when no device misses it).
	Asset string `json:"asset,omitempty"`
}

// severityAsCVSS is the CVSS points a vendor severity stands in for.
func severityAsCVSS(sev string) float64 {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 22
	case "important", "high":
		return 16
	case "moderate", "medium":
		return 9
	case "low":
		return 3
	}
	return 6
}

// criticalityRank orders endpoint criticality; "" counts as medium.
func criticalityRank(c string) int {
	switch strings.ToLower(strings.TrimSpace(c)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "low":
		return 1
	}
	return 2
}

func criticalityPoints(rank int) float64 {
	switch rank {
	case 4:
		return priorityCriticality
	case 3:
		return 10
	case 1:
		return 2
	}
	return 6
}

func criticalityName(rank int) string {
	return map[int]string{4: "critical", 3: "high", 2: "medium", 1: "low"}[rank]
}

// priorityScore scores one update row. assetRank is criticalityRank of the
// most critical device missing it, 0 when no device misses it.
func priorityScore(r UpdateRow, assetRank int) (int, PriorityFactors) {
	var f PriorityFactors
	if len(r.KEV) > 0 {
		f.KEV = priorityKEV
	}
	if r.CVSS != nil {
		f.CVSS = math.Min(math.Max(*r.CVSS, 0), 10) / 10 * priorityCVSS
	} else {
		f.CVSS, f.CVSSFromSeverity = severityAsCVSS(r.Severity), true
	}
	if r.EPSS != nil {
		f.EPSS = math.Min(math.Max(*r.EPSS, 0), 1) * priorityEPSS
	}
	if r.Missing > 0 {
		if assetRank == 0 {
			assetRank = 2
		}
		f.Criticality = criticalityPoints(assetRank)
		f.Asset = criticalityName(assetRank)
		f.Breadth = math.Min(priorityBreadth, priorityBreadth*math.Log10(1+float64(r.Missing))/3)
	}
	round := func(v float64) float64 { return math.Round(v*10) / 10 }
	f.KEV, f.CVSS, f.EPSS, f.Criticality, f.Breadth = round(f.KEV), round(f.CVSS), round(f.EPSS), round(f.Criticality), round(f.Breadth)
	total := f.KEV + f.CVSS + f.EPSS + f.Criticality + f.Breadth
	return int(math.Round(math.Min(total, 100))), f
}
