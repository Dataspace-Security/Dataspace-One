package connectors

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/extract"
)

// Inspection is what one item's content yielded: a label and detector
// counts. No content and no matched values -- the same rule as the endpoint
// scan's findings.
type Inspection struct {
	Label     detection.Label
	Matches   json.RawMessage
	Truncated bool
	// Hash is the SHA-256 of the content when it was read whole, for
	// duplicate detection across places; '' when it was cut at the cap.
	Hash string
}

// Sensitive reports whether the inspection is worth a finding: above
// INTERNAL, the endpoint scan's cut-off.
func (i Inspection) Sensitive() bool { return i.Label.Rank > detection.Internal.Rank }

// Inspect runs the detection engine over content, the way the endpoint
// scanner does for one file: a document or archive is read for its text
// (internal/extract), the macro check sees the container, and the result is
// classified by the engine's own label rules.
func Inspect(reg *detection.Registry, content []byte, truncated bool, maxBytes int) Inspection {
	if reg == nil {
		reg = detection.Default()
	}
	text, container := string(content), ""
	if x, ok := extract.Text(content, maxBytes); ok {
		container, text = text, x.Text
		truncated = truncated || x.Truncated
	}
	opts := detection.DefaultOptions()
	opts.MaxBytes = maxBytes
	opts.Container = container
	res := reg.Scan(text, opts)
	counts := map[string]int{}
	for k, v := range res.Counts {
		if v > 0 {
			counts[k] = v
		}
	}
	matches, _ := json.Marshal(counts)
	out := Inspection{Label: res.Label, Matches: matches, Truncated: truncated || res.Truncated}
	if !truncated {
		sum := sha256.Sum256(content)
		out.Hash = hex.EncodeToString(sum[:])
	}
	return out
}
