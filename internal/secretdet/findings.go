// Package secretdet names the built-in detectors that match a secret-shaped
// string. It does not hold a secret value, and it does not say a key is live.
package secretdet

// Detectors are those patterns. Aadhaar, a card number, and an email are not in this list.
func Detectors() []string {
	return []string{
		"aws_access_key",
		"private_key",
		"jwt",
		"github_token",
		"google_api_key",
		"slack_token",
		"stripe_live_key",
		"azure_storage_key",
		"db_connection_string",
	}
}

// Finding is how many events named one of those detectors.
type Finding struct {
	Detector string `json:"detector"`
	Events   int    `json:"events"`
}

// LivenessUnknown is the only liveness this report can state.
const LivenessUnknown = "unknown"

func known() map[string]struct{} {
	out := make(map[string]struct{}, len(Detectors()))
	for _, id := range Detectors() {
		out[id] = struct{}{}
	}
	return out
}

// Keep drops a row that is not one of those detectors, or that counted nothing.
func Keep(rows []Finding) []Finding {
	ok := known()
	out := make([]Finding, 0, len(rows))
	for _, row := range rows {
		if _, yes := ok[row.Detector]; !yes || row.Events < 1 {
			continue
		}
		out = append(out, Finding{Detector: row.Detector, Events: row.Events})
	}
	return out
}

// Present reports whether this detector is one of those patterns and it matched
// at least once. A count of zero is not a match.
func Present(detector string, count int) bool {
	if count < 1 {
		return false
	}
	_, ok := known()[detector]
	return ok
}
