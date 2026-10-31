package decision

import (
	"github.com/dataspace-security/dssone/internal/edm"
	"github.com/dataspace-security/dssone/internal/policy"
)

// matchDatasets runs the bundle's exact-match indexes over the content.
//
// Returns nil when the bundle carries none, which is the common case and the
// fast one: a tenant that has not uploaded a dataset never enters this code, so
// the feature costs nothing until it is used.
//
// The record thresholds come from the policies rather than from here. A bundle
// may hold one index that two policies read differently -- "any one of our
// customers went to a USB stick" and "fifty of them did" are different rules
// over the same data -- so the scan uses the most permissive setting any policy
// asked for and the evaluator applies each policy's own threshold to the count.
func (l *Loop) matchDatasets(bundle *policy.Bundle, content string) map[string]policy.DatasetHit {
	if bundle == nil || len(bundle.Datasets) == 0 || content == "" {
		return nil
	}
	// EDM is a paid add-on. When the bundle source can report feature
	// effectiveness and says edm is off for this tenant, skip index matching
	// entirely -- a tenant without EDM does not run it. This gate withholds
	// only the exact-match add-on; the surrounding decision loop (detectors,
	// labels, verdict) has already run and is never turned off here, so the
	// core DLP path stays fail-open (ADR-0004).
	if !l.featureOn("dlp", "edm") {
		return nil
	}

	opt := edm.DefaultMatchOptions()
	opt.MaxBytes = int(l.opt.MaxInspectBytes)

	var hits map[string]policy.DatasetHit
	for i := range bundle.Datasets {
		index := &bundle.Datasets[i]
		if minFields := lowestMinFields(bundle, index.Dataset); minFields > 0 {
			opt.MinFields = minFields
		} else {
			opt.MinFields = edm.DefaultMinFields
		}

		got := index.Scan(content, opt)
		if !got.Matched {
			continue
		}
		if hits == nil {
			hits = make(map[string]policy.DatasetHit, len(bundle.Datasets))
		}
		hits[index.Dataset] = policy.DatasetHit{Records: got.Records, Fields: got.Fields}
	}
	return hits
}

// lowestMinFields finds the most permissive co-occurrence threshold any policy
// asks of this dataset, so one scan serves them all.
func lowestMinFields(bundle *policy.Bundle, dataset string) int {
	lowest := 0
	walk(bundle, dataset, &lowest)
	return lowest
}

func walk(bundle *policy.Bundle, dataset string, lowest *int) {
	var visit func(c policy.Condition)
	visit = func(c policy.Condition) {
		if c.Data != nil && c.Data.Dataset == dataset && c.Data.MinFields > 0 {
			if *lowest == 0 || c.Data.MinFields < *lowest {
				*lowest = c.Data.MinFields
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
}
