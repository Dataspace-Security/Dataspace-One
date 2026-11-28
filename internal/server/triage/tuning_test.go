package triage

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

func inc(policyID uuid.UUID, resolution string, opts ...func(*store.ResolvedIncident)) store.ResolvedIncident {
	r := store.ResolvedIncident{ID: uuid.New(), PolicyID: policyID, Resolution: resolution,
		Detectors: map[string]store.DetectorRange{}}
	for _, o := range opts {
		o(&r)
	}
	return r
}

func det(name string, count int, conf float64) func(*store.ResolvedIncident) {
	return func(r *store.ResolvedIncident) {
		r.Detectors[name] = store.DetectorRange{MinCount: count, MaxCount: count, MinConfidence: conf, MaxConfidence: conf}
	}
}

func host(h string) func(*store.ResolvedIncident) {
	return func(r *store.ResolvedIncident) { r.Hosts = append(r.Hosts, h) }
}

func blame(d, cause string) func(*store.ResolvedIncident) {
	return func(r *store.ResolvedIncident) { r.FPDetector, r.FPCause = d, cause }
}

func pol(name, stage, detector string, minCount int, minConf float64) Policy {
	p := Policy{ID: uuid.New(), Name: name, Stage: stage, Enabled: true}
	if detector != "" {
		p.Rule.Match = policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.Email}},
			{Data: &policy.DataCondition{Detector: detector, MinCount: minCount, MinConfidence: minConf}},
		}}
	}
	return p
}

func findKind(t *testing.T, r Report, kind string) Suggestion {
	t.Helper()
	for _, s := range r.Suggestions {
		if s.Kind == kind {
			return s
		}
	}
	t.Fatalf("no %s suggestion in %+v", kind, r.Suggestions)
	return Suggestion{}
}

func hasKind(r Report, kind string) bool {
	for _, s := range r.Suggestions {
		if s.Kind == kind {
			return true
		}
	}
	return false
}

func TestRaiseMinCountWhenItSeparatesMisfiresFromRealCases(t *testing.T) {
	p := pol("PAN in email", "enforce", "pan", 1, 0)
	incs := []store.ResolvedIncident{
		inc(p.ID, "false_positive", det("pan", 1, 0.9), blame("pan", "detector")),
		inc(p.ID, "false_positive", det("pan", 2, 0.9), blame("pan", "detector")),
		inc(p.ID, "false_positive", det("pan", 1, 0.9)),
		inc(p.ID, "true_positive", det("pan", 12, 0.9)),
		inc(p.ID, "true_positive", det("pan", 5, 0.9)),
	}
	r := Build([]Policy{p}, incs, nil)
	s := findKind(t, r, RaiseMinCount)
	if s.Current != "1" || s.Proposed != "3" || s.Avoided != 3 || s.KeptTrue != 2 || s.Detector != "pan" {
		t.Fatalf("suggestion = %+v, want min_count 1 -> 3 avoiding 3 and keeping 2", s)
	}
	if len(r.Policies) != 1 || r.Policies[0].Rate != 0.6 || r.Policies[0].TopDetector != "pan" {
		t.Fatalf("policy rate = %+v", r.Policies)
	}
	if hasKind(r, MoveToSimulate) {
		t.Fatal("a policy with a concrete fix and a 60% rate should not also be sent back to simulate")
	}
}

func TestRaiseConfidenceWhenCountsOverlap(t *testing.T) {
	p := pol("Aadhaar", "enforce", "aadhaar", 0, 0.5)
	incs := []store.ResolvedIncident{
		inc(p.ID, "false_positive", det("aadhaar", 4, 0.62)),
		inc(p.ID, "false_positive", det("aadhaar", 6, 0.71)),
		inc(p.ID, "true_positive", det("aadhaar", 3, 0.93)),
	}
	s := findKind(t, Build([]Policy{p}, incs, nil), RaiseConfidence)
	if s.Current != "0.50" || s.Proposed != "0.76" {
		t.Fatalf("suggestion = %+v, want confidence 0.50 -> 0.76", s)
	}
}

func TestNoDetectorChangeThatWouldLoseRealCases(t *testing.T) {
	p := pol("Aadhaar", "enforce", "aadhaar", 0, 0)
	incs := []store.ResolvedIncident{
		inc(p.ID, "false_positive", det("aadhaar", 5, 0.9)),
		inc(p.ID, "false_positive", det("aadhaar", 6, 0.95)),
		inc(p.ID, "true_positive", det("aadhaar", 2, 0.6)),
	}
	r := Build([]Policy{p}, incs, nil)
	if hasKind(r, RaiseMinCount) || hasKind(r, RaiseConfidence) {
		t.Fatalf("suggested a threshold that drops a true positive: %+v", r.Suggestions)
	}
}

func TestTrustDestinationBehindMostMisfires(t *testing.T) {
	p := pol("Uploads", "enforce", "", 0, 0)
	incs := []store.ResolvedIncident{
		inc(p.ID, "false_positive", host("files.partner.example"), blame("", "destination")),
		inc(p.ID, "false_positive", host("files.partner.example")),
		inc(p.ID, "false_positive", host("other.example")),
		inc(p.ID, "true_positive", host("mega.example")),
	}
	s := findKind(t, Build([]Policy{p}, incs, nil), TrustDestination)
	if s.Destination != "files.partner.example" || s.Avoided != 2 || s.KeptTrue != 1 {
		t.Fatalf("suggestion = %+v", s)
	}

	// Already trusted (for every policy): not suggested again.
	r := Build([]Policy{p}, incs, map[uuid.UUID][]string{uuid.Nil: {"*.partner.example"}})
	if hasKind(r, TrustDestination) {
		t.Fatal("suggested trusting a destination that is already trusted")
	}

	// Real cases go there too: not suggested.
	incs = append(incs, inc(p.ID, "true_positive", host("files.partner.example")))
	if hasKind(Build([]Policy{p}, incs, nil), TrustDestination) {
		t.Fatal("suggested trusting a destination that confirmed cases also went to")
	}
}

func TestMoveToSimulateWhenMostlyWrongAndNothingNarrowerFits(t *testing.T) {
	p := pol("Broad rule", "enforce", "", 0, 0)
	var incs []store.ResolvedIncident
	for range 4 {
		incs = append(incs, inc(p.ID, "false_positive"))
	}
	incs = append(incs, inc(p.ID, "true_positive"))
	s := findKind(t, Build([]Policy{p}, incs, nil), MoveToSimulate)
	if s.Current != "enforce" || s.Proposed != "simulate" || s.Avoided != 4 {
		t.Fatalf("suggestion = %+v", s)
	}

	// Already simulating: nothing to move.
	p.Stage = "simulate"
	if hasKind(Build([]Policy{p}, incs, nil), MoveToSimulate) {
		t.Fatal("suggested simulate for a simulating policy")
	}
}

func TestTooFewVerdictsSuggestNothing(t *testing.T) {
	p := pol("New rule", "enforce", "pan", 1, 0)
	incs := []store.ResolvedIncident{
		inc(p.ID, "false_positive", det("pan", 1, 0.9)),
		inc(p.ID, "false_positive", det("pan", 1, 0.9)),
	}
	r := Build([]Policy{p}, incs, nil)
	if len(r.Suggestions) != 0 {
		t.Fatalf("two verdicts produced suggestions: %+v", r.Suggestions)
	}
	if len(r.Policies) != 1 || r.Policies[0].Rate != 1 {
		t.Fatalf("the rate is still reported: %+v", r.Policies)
	}
}

func TestRatesAreRankedWorstFirstAndDeletedPoliciesDropOut(t *testing.T) {
	good, bad := pol("Good", "enforce", "", 0, 0), pol("Bad", "enforce", "", 0, 0)
	gone := uuid.New()
	incs := []store.ResolvedIncident{
		inc(good.ID, "true_positive", det("pan", 3, 0.9)),
		inc(good.ID, "false_positive", det("pan", 1, 0.9), blame("pan", "")),
		inc(good.ID, "true_positive", det("pan", 4, 0.9)),
		inc(bad.ID, "false_positive", det("aadhaar", 1, 0.5), det("pan", 1, 0.5), blame("aadhaar", "")),
		inc(bad.ID, "false_positive", det("aadhaar", 1, 0.5)),
		inc(gone, "false_positive", det("aadhaar", 1, 0.5)),
	}
	r := Build([]Policy{good, bad}, incs, nil)
	if len(r.Policies) != 2 || r.Policies[0].PolicyName != "Bad" {
		t.Fatalf("policies = %+v, want Bad first and the deleted policy gone", r.Policies)
	}
	// aadhaar: 3 resolved (one under the deleted policy), 3 false positives.
	// pan: 4 resolved, 1 false positive (the one blamed on aadhaar is not
	// pan's).
	if r.Detectors[0].Detector != "aadhaar" || r.Detectors[0].Rate != 1 || r.Detectors[0].Policies != 2 {
		t.Fatalf("detectors = %+v", r.Detectors)
	}
	if pan := r.Detectors[1]; pan.Detector != "pan" || pan.Resolved != 4 || pan.FalsePositives != 1 {
		t.Fatalf("pan = %+v", pan)
	}
}

func TestThresholdsFindsTheDetectorAnywhereInTheRule(t *testing.T) {
	c := policy.Condition{Any: []policy.Condition{
		{Not: &policy.Condition{Channel: []policy.Channel{policy.USB}}},
		{All: []policy.Condition{{Data: &policy.DataCondition{Detector: "pan", MinCount: 4, MinConfidence: 0.8}}}},
	}}
	if n, f := thresholds(c, "pan"); n != 4 || f != 0.8 {
		t.Fatalf("thresholds = %d %v", n, f)
	}
	if n, f := thresholds(c, "aadhaar"); n != 0 || f != 0 {
		t.Fatalf("absent detector = %d %v", n, f)
	}
}
