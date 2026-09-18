package siem

import (
	"encoding/json"
	"sort"
)

// decodeCounts reads the stored match summary into detector name to count.
//
// The column holds {"aadhaar": {"count": 412, "confidence": 0.95}} from the
// ingest path. Tolerant of a shape it does not recognise: a SIEM feed that
// stops on one malformed row is a feed a SOC stops trusting, and the rest of
// the event is still worth sending.
func decodeCounts(raw json.RawMessage) map[string]int {
	if len(raw) == 0 {
		return nil
	}
	var detailed map[string]struct {
		Count int `json:"count"`
	}
	if err := json.Unmarshal(raw, &detailed); err == nil {
		out := make(map[string]int, len(detailed))
		for k, v := range detailed {
			out[k] = v.Count
		}
		return out
	}

	// The discovery path stores a plain name-to-count map.
	var flat map[string]int
	if err := json.Unmarshal(raw, &flat); err == nil {
		return flat
	}
	return nil
}

// sortedKeys makes the rendering deterministic, so the same event produces the
// same line twice -- which is what lets a SIEM deduplicate a retried delivery.
func sortedKeys(m map[string]int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
