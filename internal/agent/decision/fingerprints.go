package decision

import (
	"github.com/dataspace-security/dssone/internal/fingerprint"
	"github.com/dataspace-security/dssone/internal/policy"
)

// matchFingerprints runs the bundle's document fingerprints over the
// content.
//
// Returns nil when the bundle carries none, the common and fast case --
// matchDatasets' own comment gives the same reasoning: a tenant that has
// not uploaded a fingerprint never enters this code.
//
// The similarity threshold comes from the policies rather than from here,
// the same reasoning matchDatasets' own comment gives for MinFields: a
// bundle may hold one fingerprint that two policies read differently, so the
// scan uses the most permissive (lowest) threshold any policy asked for and
// the evaluator applies each policy's own threshold to the result.
func (l *Loop) matchFingerprints(bundle *policy.Bundle, content string) map[string]policy.FingerprintHit {
	if bundle == nil || len(bundle.Fingerprints) == 0 || content == "" {
		return nil
	}

	opt := fingerprint.DefaultOptions()
	opt.MaxBytes = int(l.opt.MaxInspectBytes)

	var hits map[string]policy.FingerprintHit
	for i := range bundle.Fingerprints {
		index := &bundle.Fingerprints[i]
		if minSim := lowestMinSimilarity(bundle, index.Name); minSim > 0 {
			opt.MinSimilarity = minSim
		} else {
			opt.MinSimilarity = fingerprint.DefaultMinSimilarity
		}

		res := index.Scan(content, opt)
		if !res.IsMatch {
			continue
		}
		if hits == nil {
			hits = make(map[string]policy.FingerprintHit, len(bundle.Fingerprints))
		}
		hits[index.Name] = policy.FingerprintHit{
			Matched: res.Matched, Total: res.Total, Similarity: res.Similarity,
		}
	}
	return hits
}

// lowestMinSimilarity finds the most permissive containment threshold any
// policy asks of this fingerprint, so one scan serves them all -- the
// fingerprint counterpart of lowestMinFields in datasets.go.
func lowestMinSimilarity(bundle *policy.Bundle, name string) float64 {
	lowest := 0.0
	var visit func(c policy.Condition)
	visit = func(c policy.Condition) {
		if c.Data != nil && c.Data.Fingerprint == name && c.Data.MinSimilarity > 0 {
			if lowest == 0 || c.Data.MinSimilarity < lowest {
				lowest = c.Data.MinSimilarity
			}
		}
		for _, sub := range c.All {
			visit(sub)
		}
		for _, sub := range c.Any {
			visit(sub)
		}
		if c.Not != nil {
			visit(*c.Not)
		}
	}
	for _, p := range bundle.Policies {
		visit(p.Match)
	}
	return lowest
}
