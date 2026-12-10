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

// --- Exposure context (PRD Part H, P3: intelligent patch prioritisation) ---
//
// The score above is about the patch and the fleet as a whole. Two patches
// with the same score are not equally urgent when one is missing on the
// internet-facing web servers and the other on kiosk machines in a store
// room. The contextual priority adds what this workspace knows about the
// devices actually missing the patch, and about how installs of it tend to
// go here:
//
//	base priority score            0..100  the score above, unchanged (it already
//	                                       carries asset criticality, 15 points)
//	internet-facing devices       +0..10   10 * share of the missing devices that
//	                                       face the internet, at least 5 when any does
//	sensitive data on the device  +0..8    8 * share of the missing devices holding
//	                                       restricted or highly restricted data at rest,
//	                                       at least 4 when any does
//	exploit maturity trend        +0..7    EPSS rise over the last 30 days:
//	                                       7 * min(1, rise / 0.10); a fall adds nothing
//	deployment risk               -0..5    5 * the historical failure rate of installs
//	                                       from this vendor in this fleet, once there are
//	                                       at least 5 finished installs to judge by
//
// clamped to 0..100 and rounded. Deployment risk lowers the order only
// slightly, and on purpose: an install that often fails is a reason to start
// with a pilot ring, not a reason to leave a hole open. The weekly plan says
// "start with the pilot ring" for such a row rather than hiding it.

// Context weights: the ceiling of each part.
const (
	contextInternet  = 10.0
	contextSensitive = 8.0
	contextTrend     = 7.0
	contextDeployRsk = 5.0
	// trendFull is the EPSS rise over 30 days that earns the whole trend part.
	trendFull = 0.10
	// deployMinAttempts is how many finished installs a vendor needs in this
	// fleet before its failure rate counts. Two failures out of three is an
	// anecdote.
	deployMinAttempts = 5
)

// ExposureContext is what the workspace knows about a patch's exposure.
type ExposureContext struct {
	// Missing is how many devices miss the patch (the row's Missing).
	Missing int `json:"missing"`
	// InternetFacing and Sensitive count those of them that face the
	// internet and that hold restricted data at rest.
	InternetFacing int `json:"internet_facing"`
	Sensitive      int `json:"sensitive"`
	// EPSSDelta30d is the change in the package's EPSS over 30 days; nil
	// when there is no history to compare with.
	EPSSDelta30d *float64 `json:"epss_delta_30d,omitempty"`
	// Installs and Failures are finished installs from this vendor in the
	// fleet and how many of them failed.
	Installs int `json:"installs"`
	Failures int `json:"failures"`
}

// ContextFactors is how the contextual priority was made: the base score and
// each added (or, for deployment risk, subtracted) part.
type ContextFactors struct {
	Base           int     `json:"base"`
	InternetFacing float64 `json:"internet_facing"`
	Sensitive      float64 `json:"sensitive"`
	Trend          float64 `json:"trend"`
	DeployRisk     float64 `json:"deploy_risk"`
	// FailureRate is Failures/Installs, 0 when below the minimum.
	FailureRate float64 `json:"failure_rate"`
}

// shareWithFloor is ceiling * share of n in total, at least half the ceiling
// once any is present: one exposed internet-facing server out of four hundred
// laptops is still an exposed internet-facing server.
func shareWithFloor(n, total int, ceiling float64) float64 {
	if n <= 0 || total <= 0 {
		return 0
	}
	v := ceiling * float64(n) / float64(total)
	if v < ceiling/2 {
		v = ceiling / 2
	}
	return math.Min(v, ceiling)
}

// ContextualPriority adds the exposure context to a base priority score.
func ContextualPriority(base int, c ExposureContext) (int, ContextFactors) {
	f := ContextFactors{Base: base}
	if c.Missing > 0 {
		f.InternetFacing = shareWithFloor(c.InternetFacing, c.Missing, contextInternet)
		f.Sensitive = shareWithFloor(c.Sensitive, c.Missing, contextSensitive)
	}
	if c.EPSSDelta30d != nil && *c.EPSSDelta30d > 0 {
		f.Trend = math.Min(1, *c.EPSSDelta30d/trendFull) * contextTrend
	}
	if c.Installs >= deployMinAttempts {
		f.FailureRate = float64(c.Failures) / float64(c.Installs)
		f.DeployRisk = f.FailureRate * contextDeployRsk
	}
	round := func(v float64) float64 { return math.Round(v*10) / 10 }
	f.InternetFacing, f.Sensitive, f.Trend, f.DeployRisk = round(f.InternetFacing), round(f.Sensitive), round(f.Trend), round(f.DeployRisk)
	f.FailureRate = math.Round(f.FailureRate*1000) / 1000
	total := float64(base) + f.InternetFacing + f.Sensitive + f.Trend - f.DeployRisk
	return int(math.Round(math.Max(0, math.Min(total, 100)))), f
}

// HighDeploymentRisk reports whether a vendor's failure rate is high enough
// that a plan should start with the pilot ring: one install in five failing.
func HighDeploymentRisk(f ContextFactors) bool { return f.FailureRate >= 0.2 }
