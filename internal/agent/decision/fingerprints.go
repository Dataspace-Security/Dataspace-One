package decision

import (
	"github.com/dataspace-security/dlp/internal/fingerprint"
	"github.com/dataspace-security/dlp/internal/policy"
)

// matchFingerprints runs the bundle's document fingerprints over the
// content.
//
// Returns nil when the bundle carries none, the common and fast case --
// matchDatasets' own comment gives the same reasoning: a tenant that has
// not uploaded a fingerprint never enters this code.
//
// Unlike matchDatasets, there is no per-policy threshold to read here: v1
// has no policy condition that names a fingerprint, so every configured one
// is scanned at internal/fingerprint's own default similarity threshold. A
// future policy condition selecting a fingerprint by name, the way
// Condition.Data already does for a dataset, would read this the same way
// lowestMinFields reads one for datasets -- the gap is in the policy model,
// not in this scan.
func (l *Loop) matchFingerprints(bundle *policy.Bundle, content string) map[string]policy.FingerprintHit {
	if bundle == nil || len(bundle.Fingerprints) == 0 || content == "" {
		return nil
	}

	opt := fingerprint.DefaultOptions()
	opt.MaxBytes = int(l.opt.MaxInspectBytes)

	var hits map[string]policy.FingerprintHit
	for i := range bundle.Fingerprints {
		index := &bundle.Fingerprints[i]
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
