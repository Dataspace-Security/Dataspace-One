// Package triage turns what analysts decided about incidents into tuning
// advice: which policies and detectors misfire most, and one concrete change
// for each that would have avoided it.
//
// It is pure: the store hands it closed incidents and policies, and it
// returns rates and suggestions. Nothing here reads a person's activity; the
// unit is a policy verdict an analyst already gave.
package triage

import (
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Suggestion kinds. Each is one change an administrator makes in the policy
// editor (or, for a destination, on the trusted-activity list).
const (
	RaiseMinCount     = "raise_min_count"
	RaiseConfidence   = "raise_confidence"
	TrustDestination  = "trust_destination"
	MoveToSimulate    = "move_to_simulate"
	falsePositive     = "false_positive"
	truePositive      = "true_positive"
	minResolved       = 3   // fewer closed cases than this is anecdote, not a rate
	minFalsePositives = 2   // one misfire is not a pattern
	hostShare         = 0.5 // a destination in at least half the misfires
	hostTPCeiling     = 0.25
	simulateRate      = 0.5
	simulateResolved  = 5
	confidenceStep    = 0.05
	confidenceCeiling = 0.99
)

// Policy is what tuning needs to know about one policy.
type Policy struct {
	ID      uuid.UUID
	Name    string
	Stage   string
	Enabled bool
	Rule    store.PolicyRuleDoc
}

// PolicyRate is one policy's false-positive rate over the window.
type PolicyRate struct {
	PolicyID       uuid.UUID `json:"policy_id"`
	PolicyName     string    `json:"policy_name"`
	Stage          string    `json:"stage"`
	Resolved       int       `json:"resolved"`
	FalsePositives int       `json:"false_positives"`
	Rate           float64   `json:"rate"`
	// TopDetector is the detector most often blamed (or, when nobody said,
	// most often present) in its false positives.
	TopDetector string `json:"top_detector,omitempty"`
}

// DetectorRate is one detector's false-positive rate across every policy.
type DetectorRate struct {
	Detector       string  `json:"detector"`
	Resolved       int     `json:"resolved"`
	FalsePositives int     `json:"false_positives"`
	Rate           float64 `json:"rate"`
	Policies       int     `json:"policies"`
}

// Suggestion is one concrete change.
type Suggestion struct {
	Kind       string    `json:"kind"`
	PolicyID   uuid.UUID `json:"policy_id"`
	PolicyName string    `json:"policy_name"`
	// Detector, for raise_min_count and raise_confidence.
	Detector string `json:"detector,omitempty"`
	// Destination, for trust_destination: the host to add.
	Destination string `json:"destination,omitempty"`
	// Current and Proposed are the setting before and after, as the editor
	// shows it ("1" -> "4", "0.60" -> "0.85", "enforce" -> "simulate").
	Current  string `json:"current,omitempty"`
	Proposed string `json:"proposed,omitempty"`
	// Avoided is how many of the window's false positives the change would
	// have kept out; KeptTrue confirms how many true positives it keeps.
	Avoided        int     `json:"avoided"`
	KeptTrue       int     `json:"kept_true"`
	FalsePositives int     `json:"false_positives"`
	Resolved       int     `json:"resolved"`
	Rate           float64 `json:"rate"`
	Reason         string  `json:"reason"`
	// Score orders suggestions: misfires avoided, weighted by how bad the
	// policy's rate is.
	Score float64 `json:"score"`
}

// Report is the whole tuning view.
type Report struct {
	Policies    []PolicyRate   `json:"policies"`
	Detectors   []DetectorRate `json:"detectors"`
	Suggestions []Suggestion   `json:"suggestions"`
}

// Build computes the report. trustedHosts are destinations already trusted
// (for any policy or the one in question), keyed "" for every policy and by
// policy id otherwise, so a destination already trusted is not suggested
// again.
func Build(policies []Policy, incidents []store.ResolvedIncident, trustedHosts map[uuid.UUID][]string) Report {
	byID := make(map[uuid.UUID]Policy, len(policies))
	for _, p := range policies {
		byID[p.ID] = p
	}

	grouped := map[uuid.UUID][]store.ResolvedIncident{}
	for _, inc := range incidents {
		grouped[inc.PolicyID] = append(grouped[inc.PolicyID], inc)
	}

	report := Report{Policies: []PolicyRate{}, Detectors: []DetectorRate{}, Suggestions: []Suggestion{}}
	for id, incs := range grouped {
		p, ok := byID[id]
		if !ok {
			continue // deleted since: nothing to edit
		}
		rate := policyRate(p, incs)
		report.Policies = append(report.Policies, rate)
		report.Suggestions = append(report.Suggestions,
			suggestFor(p, rate, incs, append(slices.Clone(trustedHosts[uuid.Nil]), trustedHosts[id]...))...)
	}
	report.Detectors = detectorRates(incidents)

	slices.SortFunc(report.Policies, func(a, b PolicyRate) int {
		return compareRate(a.Rate, b.Rate, a.FalsePositives, b.FalsePositives, a.PolicyName, b.PolicyName)
	})
	slices.SortFunc(report.Detectors, func(a, b DetectorRate) int {
		return compareRate(a.Rate, b.Rate, a.FalsePositives, b.FalsePositives, a.Detector, b.Detector)
	})
	slices.SortStableFunc(report.Suggestions, func(a, b Suggestion) int {
		switch {
		case a.Score != b.Score:
			if a.Score > b.Score {
				return -1
			}
			return 1
		case a.PolicyName != b.PolicyName:
			return strings.Compare(a.PolicyName, b.PolicyName)
		}
		return strings.Compare(a.Kind, b.Kind)
	})
	return report
}

// compareRate orders worst first: highest rate, then most misfires, then name.
func compareRate(ra, rb float64, fa, fb int, na, nb string) int {
	switch {
	case ra != rb:
		if ra > rb {
			return -1
		}
		return 1
	case fa != fb:
		return fb - fa
	}
	return strings.Compare(na, nb)
}

func policyRate(p Policy, incs []store.ResolvedIncident) PolicyRate {
	out := PolicyRate{PolicyID: p.ID, PolicyName: p.Name, Stage: stageOf(p), Resolved: len(incs)}
	blamed := map[string]int{}
	for _, inc := range incs {
		if inc.Resolution != falsePositive {
			continue
		}
		out.FalsePositives++
		for _, d := range blamedDetectors(inc) {
			blamed[d]++
		}
	}
	out.Rate = ratio(out.FalsePositives, out.Resolved)
	out.TopDetector = topKey(blamed)
	return out
}

func stageOf(p Policy) string {
	if p.Stage == "" {
		return string(policy.StageEnforce)
	}
	return p.Stage
}

// blamedDetectors is the detector the analyst named, or -- when they did not
// say -- every detector the incident's events reported.
func blamedDetectors(inc store.ResolvedIncident) []string {
	if inc.FPDetector != "" {
		return []string{inc.FPDetector}
	}
	out := make([]string, 0, len(inc.Detectors))
	for d := range inc.Detectors {
		out = append(out, d)
	}
	slices.Sort(out)
	return out
}

func detectorRates(incidents []store.ResolvedIncident) []DetectorRate {
	type acc struct {
		resolved, fp int
		policies     map[uuid.UUID]bool
	}
	all := map[string]*acc{}
	get := func(d string) *acc {
		a := all[d]
		if a == nil {
			a = &acc{policies: map[uuid.UUID]bool{}}
			all[d] = a
		}
		return a
	}
	for _, inc := range incidents {
		for d := range inc.Detectors {
			a := get(d)
			a.resolved++
			a.policies[inc.PolicyID] = true
		}
		if inc.Resolution != falsePositive {
			continue
		}
		for _, d := range blamedDetectors(inc) {
			a := get(d)
			if _, seen := inc.Detectors[d]; !seen {
				// Blamed but not reported (an older event shape): still a
				// resolved case for that detector.
				a.resolved++
				a.policies[inc.PolicyID] = true
			}
			a.fp++
		}
	}
	out := make([]DetectorRate, 0, len(all))
	for d, a := range all {
		if a.resolved == 0 {
			continue
		}
		out = append(out, DetectorRate{Detector: d, Resolved: a.resolved, FalsePositives: a.fp,
			Rate: ratio(a.fp, a.resolved), Policies: len(a.policies)})
	}
	return out
}

func suggestFor(p Policy, rate PolicyRate, incs []store.ResolvedIncident, trusted []string) []Suggestion {
	if rate.Resolved < minResolved || rate.FalsePositives < minFalsePositives {
		return nil
	}
	base := Suggestion{PolicyID: p.ID, PolicyName: p.Name, FalsePositives: rate.FalsePositives,
		Resolved: rate.Resolved, Rate: rate.Rate}

	var fps, tps []store.ResolvedIncident
	for _, inc := range incs {
		switch inc.Resolution {
		case falsePositive:
			fps = append(fps, inc)
		case truePositive:
			tps = append(tps, inc)
		}
	}

	var out []Suggestion
	if s, ok := suggestDestination(base, fps, tps, trusted); ok {
		out = append(out, s)
	}
	if s, ok := suggestDetector(base, p, rate.TopDetector, fps, tps); ok {
		out = append(out, s)
	}
	stage := stageOf(p)
	if stage != string(policy.StageSimulate) && rate.Resolved >= simulateResolved &&
		rate.Rate >= simulateRate && (len(out) == 0 || rate.Rate >= 0.8) {
		s := base
		s.Kind, s.Current, s.Proposed = MoveToSimulate, stage, string(policy.StageSimulate)
		s.Avoided = rate.FalsePositives
		s.Reason = "More than half of this policy's closed cases were false positives. In Simulate it records what it would do and opens no cases while you tune it."
		out = append(out, s)
	}
	for i := range out {
		out[i].Score = float64(out[i].Avoided) * (0.5 + rate.Rate)
	}
	return out
}

// suggestDestination proposes trusting a host that sits behind at least half
// of the policy's misfires and few of its real cases.
func suggestDestination(base Suggestion, fps, tps []store.ResolvedIncident, trusted []string) (Suggestion, bool) {
	counts := map[string]int{}
	for _, inc := range fps {
		if inc.FPCause != "" && inc.FPCause != "destination" {
			continue
		}
		for _, h := range dedupe(inc.Hosts) {
			counts[h]++
		}
	}
	host := topKey(counts)
	if host == "" || counts[host] < minFalsePositives || ratio(counts[host], len(fps)) < hostShare {
		return Suggestion{}, false
	}
	for _, t := range trusted {
		if policy.DomainMatches(t, host) {
			return Suggestion{}, false
		}
	}
	tpHits := 0
	for _, inc := range tps {
		if slices.Contains(inc.Hosts, host) {
			tpHits++
		}
	}
	if len(tps) > 0 && ratio(tpHits, len(tps)) > hostTPCeiling {
		return Suggestion{}, false // real cases go there too
	}
	s := base
	s.Kind, s.Destination, s.Proposed = TrustDestination, host, host
	s.Avoided, s.KeptTrue = counts[host], len(tps)-tpHits
	s.Reason = "Most of this policy's false positives went to " + host +
		". Trusting it keeps recording those events and stops them opening cases."
	return s, true
}

// suggestDetector proposes the smallest threshold that would have dropped
// every misfire on the blamed detector and kept every true positive. If no
// threshold separates the two, it proposes nothing rather than trade real
// cases for a quieter queue.
func suggestDetector(base Suggestion, p Policy, detector string, fps, tps []store.ResolvedIncident) (Suggestion, bool) {
	if detector == "" {
		return Suggestion{}, false
	}
	curCount, curConf := thresholds(p.Rule.Match, detector)

	fpMaxCount, fpMaxConf, avoided := 0, 0.0, 0
	for _, inc := range fps {
		r, ok := inc.Detectors[detector]
		if !ok || (inc.FPDetector != "" && inc.FPDetector != detector) {
			continue
		}
		avoided++
		fpMaxCount = max(fpMaxCount, r.MaxCount)
		fpMaxConf = math.Max(fpMaxConf, r.MaxConfidence)
	}
	if avoided < minFalsePositives {
		return Suggestion{}, false
	}
	tpMinCount, tpMinConf, kept := math.MaxInt, math.Inf(1), 0
	for _, inc := range tps {
		if r, ok := inc.Detectors[detector]; ok {
			kept++
			tpMinCount = min(tpMinCount, r.MinCount)
			tpMinConf = math.Min(tpMinConf, r.MinConfidence)
		}
	}

	s := base
	s.Detector, s.Avoided, s.KeptTrue = detector, avoided, kept
	if proposed := fpMaxCount + 1; proposed > curCount && proposed <= tpMinCount && fpMaxCount > 0 {
		s.Kind = RaiseMinCount
		s.Current, s.Proposed = itoa(max(curCount, 1)), itoa(proposed)
		s.Reason = "Every false positive on " + detector + " found " + itoa(fpMaxCount) +
			" or fewer matches; every confirmed case found at least " + countOrAny(tpMinCount) + "."
		return s, true
	}
	proposed := math.Min(confidenceCeiling, math.Ceil((fpMaxConf+confidenceStep)*100)/100)
	if fpMaxConf > 0 && proposed > curConf && proposed <= tpMinConf {
		s.Kind = RaiseConfidence
		s.Current, s.Proposed = fixed2(curConf), fixed2(proposed)
		s.Reason = "The false positives on " + detector + " were matched with confidence " +
			fixed2(fpMaxConf) + " or less; the confirmed cases with " + confOrAny(tpMinConf) + " or more."
		return s, true
	}
	return Suggestion{}, false
}

// thresholds finds the min_count and min_confidence the rule sets for a
// detector, anywhere in its condition tree; zero when it sets none.
func thresholds(c policy.Condition, detector string) (int, float64) {
	if c.Data != nil && c.Data.Detector == detector {
		return c.Data.MinCount, c.Data.MinConfidence
	}
	for _, list := range [][]policy.Condition{c.All, c.Any} {
		for _, sub := range list {
			if n, f := thresholds(sub, detector); n != 0 || f != 0 {
				return n, f
			}
		}
	}
	if c.Not != nil {
		return thresholds(*c.Not, detector)
	}
	return 0, 0
}

func topKey(m map[string]int) string {
	best, n := "", 0
	for k, v := range m {
		if v > n || (v == n && k < best) {
			best, n = k, v
		}
	}
	return best
}

func dedupe(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func ratio(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return math.Round(float64(a)/float64(b)*1000) / 1000
}

func itoa(n int) string {
	if n == math.MaxInt {
		return "any"
	}
	return strconv.Itoa(n)
}

func fixed2(f float64) string { return strconv.FormatFloat(f, 'f', 2, 64) }

func countOrAny(n int) string {
	if n == math.MaxInt {
		return "any number (none confirmed yet)"
	}
	return itoa(n)
}

func confOrAny(f float64) string {
	if math.IsInf(f, 1) {
		return "any confidence (none confirmed yet)"
	}
	return fixed2(f)
}
