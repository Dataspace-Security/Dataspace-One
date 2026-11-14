package decision

import (
	"encoding/json"
	"sort"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
)

// MaxEvidenceItems bounds how many masked values leave the endpoint.
//
// A file with four hundred Aadhaar numbers in it does not need four hundred
// masked strings to be investigable -- the count already says how bad it is,
// and the analyst opens the file. This keeps the per-event upload bounded so a
// single bulk export cannot blow the agent's 100 MB/day budget on its own.
const MaxEvidenceItems = 20

// evidenceItem is one masked match, as it appears on the wire.
type evidenceItem struct {
	Detector string `json:"detector"`
	// Redacted is the masked form: "XXXXXXXX1234". Never the identifier.
	Redacted string `json:"redacted"`
	Count    int    `json:"count"`
}

// captureEvidence builds the evidence blob for an event, or nil.
//
// Only detection.Match.Redacted is used, never the matched text -- the detector
// produced the mask precisely so that the raw value has no path off the
// endpoint, and UIDAI guidance makes retaining a full Aadhaar number a legal
// problem rather than a preference.
//
// EvidenceFull is deliberately not implemented. It would mean regulated
// identifiers in plaintext in the control plane's database, which needs the
// client-side encryption that does not exist yet; policy validation rejects it
// at publish time so nobody can configure something that silently behaves as
// redacted.
func captureEvidence(mode policy.EvidenceMode, found detection.Result) []byte {
	if mode != policy.EvidenceRedacted {
		return nil
	}

	// One entry per detector, carrying the first mask and the total count. The
	// masks within a detector are all the same shape, so twenty of them says
	// nothing the count does not.
	byDetector := map[string]*evidenceItem{}
	for _, m := range found.Matches {
		if m.Redacted == "" {
			continue
		}
		item, ok := byDetector[m.Detector]
		if !ok {
			byDetector[m.Detector] = &evidenceItem{
				Detector: m.Detector, Redacted: m.Redacted, Count: 1,
			}
			continue
		}
		item.Count++
	}
	if len(byDetector) == 0 {
		return nil
	}

	items := make([]evidenceItem, 0, len(byDetector))
	for _, item := range byDetector {
		items = append(items, *item)
	}
	// Sorted so the same file produces the same bytes twice: an event that
	// changes shape between retries would defeat the server's deduplication.
	sort.Slice(items, func(i, j int) bool { return items[i].Detector < items[j].Detector })
	if len(items) > MaxEvidenceItems {
		items = items[:MaxEvidenceItems]
	}

	blob, err := json.Marshal(items)
	if err != nil {
		// Nothing here can fail to marshal; if it somehow did, an event with no
		// evidence is far better than no event.
		return nil
	}
	return blob
}
