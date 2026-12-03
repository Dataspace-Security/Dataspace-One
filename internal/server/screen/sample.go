// Package screen runs the detection engine on a text sample and returns
// the label and the counts. It does not keep the text.
package screen

import (
	"errors"

	"github.com/dataspace-security/dssone/internal/detection"
)

// MaxBytes is the largest sample accepted. A larger body is refused, not truncated into a stored row.
const MaxBytes = 256 << 10

// Summary is what a caller may keep. It has no copy of the sample.
type Summary struct {
	Label      string         `json:"label"`
	Counts     map[string]int `json:"counts"`
	MatchCount int            `json:"match_count"`
	Truncated  bool           `json:"truncated"`
}

// Sample scans text. An empty sample and one over MaxBytes are refused.
func Sample(text string) (Summary, error) {
	if text == "" {
		return Summary{}, errors.New("screen: the sample is empty")
	}
	if len(text) > MaxBytes {
		return Summary{}, errors.New("screen: the sample is larger than 256 KB")
	}
	res := detection.Default().Scan(text, detection.DefaultOptions())
	counts := res.Counts
	if counts == nil {
		counts = map[string]int{}
	}
	return Summary{
		Label:      res.Label.Name,
		Counts:     counts,
		MatchCount: len(res.Matches),
		Truncated:  res.Truncated,
	}, nil
}
