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
