package decision

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
)

// lowestMinSimilarity is matchFingerprints' own per-scan threshold picker --
// the fingerprint counterpart of lowestMinFields in datasets.go -- unit
// tested directly here the same way redact_test.go tests redactContent
// directly: a white-box test in package decision, not decision_test, since
// the function itself is unexported.

func bundleNamingFingerprint(conditions ...*policy.DataCondition) *policy.Bundle {
	policies := make([]policy.Policy, len(conditions))
	for i, c := range conditions {
		policies[i] = policy.Policy{
			ID: "pol", Version: 1, Enabled: true, Order: 100,
			Match:  policy.Condition{Data: c},
			Action: policy.Action{Verdict: policy.Block},
		}
	}
	return &policy.Bundle{Version: 1, Policies: policies, DefaultVerdict: policy.Log}
}

func TestLowestMinSimilarityFindsTheMostPermissiveThreshold(t *testing.T) {
	bundle := bundleNamingFingerprint(
		&policy.DataCondition{Fingerprint: "merger-memo", MinSimilarity: 0.8},
		&policy.DataCondition{Fingerprint: "merger-memo", MinSimilarity: 0.3},
		&policy.DataCondition{Fingerprint: "merger-memo", MinSimilarity: 0.6},
	)
	if got := lowestMinSimilarity(bundle, "merger-memo"); got != 0.3 {
		t.Errorf("lowestMinSimilarity() = %v, want 0.3 (the lowest of the three)", got)
	}
}

// Zero means "unset" the same way MinFields treats zero, so a policy that
// left it at the Go zero value must not be read as "requires 0.0
// similarity" -- that would make the scan's own gate always pass instead of
// falling back to the package default.
func TestLowestMinSimilarityIgnoresAnUnsetThreshold(t *testing.T) {
	bundle := bundleNamingFingerprint(
		&policy.DataCondition{Fingerprint: "merger-memo"}, // unset: 0.0
		&policy.DataCondition{Fingerprint: "merger-memo", MinSimilarity: 0.7},
	)
	if got := lowestMinSimilarity(bundle, "merger-memo"); got != 0.7 {
		t.Errorf("lowestMinSimilarity() = %v, want 0.7 -- the unset condition must not count as 0", got)
	}
}

func TestLowestMinSimilarityIsZeroWithNoPolicyNamingIt(t *testing.T) {
	bundle := bundleNamingFingerprint(
		&policy.DataCondition{Fingerprint: "a-different-memo", MinSimilarity: 0.3},
	)
	if got := lowestMinSimilarity(bundle, "merger-memo"); got != 0 {
		t.Errorf("lowestMinSimilarity() = %v, want 0 for a name no policy mentions", got)
	}
}

// The walk must reach inside all/any/not, the same tree-walk discipline
// lowestMinFields' own walk already follows -- a policy that scopes its
// data condition inside a channel clause is the ordinary shape, not the
// exception.
func TestLowestMinSimilarityWalksIntoNestedConditions(t *testing.T) {
	bundle := &policy.Bundle{
		Version: 1,
		Policies: []policy.Policy{{
			ID: "pol-nested", Version: 1, Enabled: true, Order: 100,
			Match: policy.Condition{All: []policy.Condition{
				{Channel: []policy.Channel{policy.AIPrompt}},
				{Data: &policy.DataCondition{Fingerprint: "merger-memo", MinSimilarity: 0.4}},
			}},
			Action: policy.Action{Verdict: policy.Block},
		}},
		DefaultVerdict: policy.Log,
	}
	if got := lowestMinSimilarity(bundle, "merger-memo"); got != 0.4 {
		t.Errorf("lowestMinSimilarity() = %v, want 0.4 from inside the all clause", got)
	}
}
