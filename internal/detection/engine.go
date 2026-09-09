package detection

import (
	"sort"
	"strings"
)

// Options bounds a scan. The caps exist because content inspection sits in the
// path of user I/O; see the latency budget in docs/ARCHITECTURE.md §4.
type Options struct {
	// MaxBytes caps how much extracted text is inspected. Beyond this the
	// result is marked Truncated and the event is flagged for async review.
	MaxBytes int
	// MinConfidence drops matches below the threshold before returning.
	MinConfidence float64
	// ContextWindow is how many bytes either side of a match are searched for
	// context terms.
	ContextWindow int
}

func DefaultOptions() Options {
	return Options{MaxBytes: 8 << 20, MinConfidence: 0.4, ContextWindow: 50}
}

// negativeContext marks content that looks like sample or test data. Weighted
// heavily: a fixtures file full of valid-looking card numbers is the single most
// common source of false positives in every DLP deployment.
var negativeContext = []string{
	"sample", "example", "test", "dummy", "fake", "placeholder",
	"specimen", "lorem ipsum", "do not use", "fixture", "mock",
}

// contextual is implemented by detectors that want proximity scoring.
type contextual interface{ contextTerms() []string }

func (p *pattern) contextTerms() []string { return p.context }

// Scan runs the registry over text and returns matches, per-detector counts, and
// a resolved classification label.
func (r *Registry) Scan(text string, opt Options) Result {
	res := Result{
		Counts:     map[string]int{},
		Confidence: map[string]float64{},
	}
	if opt.MaxBytes > 0 && len(text) > opt.MaxBytes {
		text = text[:opt.MaxBytes]
		res.Truncated = true
	}

	lower := strings.ToLower(text)

	var all []Match
	for _, d := range r.all {
		matches := d.Find(text)
		if len(matches) == 0 {
			continue
		}
		var terms []string
		if c, ok := d.(contextual); ok {
			terms = c.contextTerms()
		}
		for i := range matches {
			matches[i].Confidence = scoreContext(lower, matches[i], terms, opt.ContextWindow)
		}
		// A document containing many instances of one type is a data set, not
		// a passing mention. Nudge the whole group up.
		if len(matches) >= 10 {
			for i := range matches {
				matches[i].Confidence = clamp(matches[i].Confidence + 0.10)
			}
		}
		all = append(all, matches...)
	}

	kept := all[:0]
	for _, m := range all {
		if m.Confidence >= opt.MinConfidence {
			kept = append(kept, m)
		}
	}

	res.Matches = resolveOverlaps(kept)
	for _, m := range res.Matches {
		res.Counts[m.Detector]++
		if m.Confidence > res.Confidence[m.Detector] {
			res.Confidence[m.Detector] = m.Confidence
		}
	}

	res.Label = classify(res)
	return res
}

// resolveOverlaps keeps one match per span of text. Detectors are deliberately
// over-eager and their candidate patterns overlap — the first twelve digits of a
// sixteen-digit card number are Aadhaar-shaped, for instance. Reporting both
// would double-count and would occasionally attach the wrong label.
//
// Highest confidence wins; ties go to the longer match, then to the earlier one.
func resolveOverlaps(in []Match) []Match {
	if len(in) < 2 {
		out := make([]Match, len(in))
		copy(out, in)
		return out
	}

	ranked := make([]Match, len(in))
	copy(ranked, in)
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].Confidence != ranked[j].Confidence {
			return ranked[i].Confidence > ranked[j].Confidence
		}
		if ranked[i].Length != ranked[j].Length {
			return ranked[i].Length > ranked[j].Length
		}
		return ranked[i].Offset < ranked[j].Offset
	})

	var out []Match
	for _, m := range ranked {
		overlaps := false
		for _, k := range out {
			if m.Offset < k.Offset+k.Length && k.Offset < m.Offset+m.Length {
				overlaps = true
				break
			}
		}
		if !overlaps {
			out = append(out, m)
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Offset < out[j].Offset })
	return out
}

// scoreContext adjusts a match's base confidence using the terms around it.
func scoreContext(lowerText string, m Match, positive []string, window int) float64 {
	if window <= 0 {
		window = 50
	}
	start := max(0, m.Offset-window)
	end := min(len(lowerText), m.Offset+m.Length+window)
	around := lowerText[start:end]

	conf := m.Confidence
	for _, t := range positive {
		if strings.Contains(around, t) {
			conf += 0.20
			break
		}
	}
	for _, t := range negativeContext {
		if strings.Contains(around, t) {
			conf -= 0.40
			break
		}
	}
	return clamp(conf)
}

// classify resolves detection results to a single label. Deterministic, and it
// takes the highest applicable level; see docs/DETECTION.md §4.
//
// This implements only step 3 (detection-derived) of the four-step resolution.
// Explicit file labels and tenant path rules are applied by the caller, which
// has the file metadata this package deliberately does not see.
func classify(r Result) Label {
	restrictedTypes := []string{"aadhaar", "pan", "payment_card", "gstin", "private_key", "aws_access_key"}
	for _, t := range restrictedTypes {
		if r.Counts[t] >= 1 {
			return Restricted
		}
	}
	confidentialTypes := []string{"ifsc", "upi_vpa", "in_bank_account", "jwt"}
	for _, t := range confidentialTypes {
		if r.Counts[t] >= 1 {
			return Confidential
		}
	}
	// Volume of ordinary contact data is itself sensitive: one email address is
	// nothing, five hundred is a customer list.
	if r.Counts["email"]+r.Counts["in_mobile"] >= 5 {
		return Confidential
	}
	return Internal
}

func clamp(f float64) float64 {
	if f < 0 {
		return 0
	}
	if f > 1 {
		return 1
	}
	return f
}
