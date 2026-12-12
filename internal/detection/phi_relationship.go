package detection

import (
	"hash/fnv"
	"regexp"
	"strings"
)

var (
	phiMRNPattern       = regexp.MustCompile(`(?i)\b(?:mrn|patient\s*id|uhid)\s*[:#-]?\s*[a-z0-9-]{4,20}\b`)
	phiDiagnosisPattern = regexp.MustCompile(`(?i)\b(?:diagnosis|prescription|pathology|lab\s*report|diabetes|hypertension|oncology|radiology)\b`)
	phiPatientPattern   = regexp.MustCompile(`(?i)\b(?:patient\s*name|dob|date\s*of\s*birth|attending\s*physician|dr\.)\b`)
)

// PHIRelationshipDetector detects Protected Health Information by correlating
// patient identifiers, medical record numbers, and clinical diagnosis terms
// within a configurable proximity window without relying on an LLM.
type PHIRelationshipDetector struct {
	WindowChars int
}

// ID returns the stable detector identifier.
func (d PHIRelationshipDetector) ID() string { return "phi_relationship" }

// Find returns a match when at least two distinct PHI entity classes co-occur
// within WindowChars.
func (d PHIRelationshipDetector) Find(text string) []Match {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	// Most documents have nothing medical in them, and the three patterns
	// below cost far more than a substring search. A text that contains none
	// of the words they need cannot match, so it is turned away here.
	if !phiMayMatch(text) {
		return nil
	}
	return d.find(text)
}

// find is Find without the word gate.
func (d PHIRelationshipDetector) find(text string) []Match {
	win := d.WindowChars
	if win <= 0 {
		win = 400
	}

	mrnLocs := phiMRNPattern.FindAllStringIndex(text, 20)
	diagLocs := phiDiagnosisPattern.FindAllStringIndex(text, 20)
	patLocs := phiPatientPattern.FindAllStringIndex(text, 20)

	if len(mrnLocs) == 0 && len(diagLocs) == 0 {
		return nil
	}

	// Anchor around MRN hits first, falling back to diagnosis hits.
	anchors := mrnLocs
	if len(anchors) == 0 {
		anchors = diagLocs
	}

	for _, a := range anchors {
		start := a[0] - win
		if start < 0 {
			start = 0
		}
		end := a[1] + win
		if end > len(text) {
			end = len(text)
		}
		classes := 0
		if hasLocInWindow(mrnLocs, start, end) {
			classes++
		}
		if hasLocInWindow(diagLocs, start, end) {
			classes++
		}
		if hasLocInWindow(patLocs, start, end) {
			classes++
		}
		if classes >= 2 {
			conf := 0.72
			redacted := "PHI_CLUSTER(2_CLASSES)"
			if classes >= 3 {
				conf = 0.92
				redacted = "PHI_CLUSTER(3_CLASSES)"
			}
			return []Match{{
				Detector:   d.ID(),
				Offset:     a[0],
				Length:     a[1] - a[0],
				Confidence: conf,
				Redacted:   redacted,
			}}
		}
	}
	return nil
}

// phiWords are the words an anchor needs: one for a record number or patient
// identifier, one for a clinical term. Each regular expression above requires
// one of them, so a text with none cannot produce a match.
var phiWords = []string{"mrn", "uhid", "patient", "diagnosis", "prescription", "pathology",
	"diabetes", "hypertension", "oncology", "radiology"}

// phiMayMatch is false only when no phi pattern can match text. It never
// answers false for a text a pattern would match: the patterns fold case the
// way Unicode does, so the text is lower-cased the same way, and the long s
// (U+017F), which the patterns treat as "s", is folded by hand.
func phiMayMatch(text string) bool {
	lower := strings.ToLower(text)
	if strings.Contains(lower, "\u017f") {
		lower = strings.ReplaceAll(lower, "\u017f", "s")
	}
	for _, w := range phiWords {
		if strings.Contains(lower, w) {
			return true
		}
	}
	// lab\s*report
	return strings.Contains(lower, "lab") && strings.Contains(lower, "report")
}

func hasLocInWindow(locs [][]int, start, end int) bool {
	for _, loc := range locs {
		if loc[0] >= start && loc[0] <= end {
			return true
		}
	}
	return false
}

// WinnowFingerprint computes a deterministic set of 64-bit shingle hashes over
// normalized whitespace-collapsed text for fuzzy document similarity matching.
func WinnowFingerprint(text string, shingleLen int) map[uint64]struct{} {
	if shingleLen <= 0 {
		shingleLen = 24
	}
	norm := strings.Join(strings.Fields(strings.ToLower(text)), " ")
	out := make(map[uint64]struct{})
	if len(norm) < shingleLen {
		if len(norm) > 0 {
			out[hash64(norm)] = struct{}{}
		}
		return out
	}
	for i := 0; i <= len(norm)-shingleLen; i += 4 {
		out[hash64(norm[i:i+shingleLen])] = struct{}{}
	}
	return out
}

// JaccardSimilarity returns the similarity in [0, 1] between two fingerprints.
func JaccardSimilarity(a, b map[uint64]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func hash64(s string) uint64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(s))
	return h.Sum64()
}
