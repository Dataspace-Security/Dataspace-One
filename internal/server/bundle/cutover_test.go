package bundle_test

import (
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/bundle"
)

func cutoverRule(version int, name string, verdict policy.Verdict, incident bool) policy.Policy {
	return policy.Policy{ID: "11111111-1111-1111-1111-111111111111", Version: version, Name: name,
		Enabled: true, Severity: "high", Order: 10,
		Match:  policy.Condition{Channel: []policy.Channel{policy.USB}},
		Action: policy.Action{Verdict: verdict, CreateIncident: incident}}
}

func manifestOf(ps ...policy.Policy) bundle.Manifest {
	return bundle.ManifestOf(policy.Bundle{Policies: ps})
}

func TestAlignPreCutoverForgivesOnlyTheBackfill(t *testing.T) {
	for _, c := range []struct {
		name        string
		live, draft policy.Policy
		changed     bool
	}{
		{"a log policy 0124 set to false",
			cutoverRule(1, "r", policy.Log, true), cutoverRule(1, "r", policy.Log, false), false},
		{"a block policy 0124 set to true",
			cutoverRule(1, "r", policy.Block, false), cutoverRule(1, "r", policy.Block, true), false},
		{"an explicit tick on a log policy",
			cutoverRule(1, "r", policy.Log, false), cutoverRule(2, "r", policy.Log, true), true},
		{"an explicit choice that differs from the verdict rule, even at the same version",
			cutoverRule(1, "r", policy.Block, true), cutoverRule(1, "r", policy.Block, false), true},
		{"the backfill together with a rename",
			cutoverRule(1, "r", policy.Log, true), cutoverRule(1, "renamed", policy.Log, false), true},
		{"the backfill together with a new verdict",
			cutoverRule(1, "r", policy.Log, true), cutoverRule(2, "r", policy.Warn, true), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			live, draft := manifestOf(c.live), manifestOf(c.draft)
			if got := len(bundle.Diff(bundle.AlignPreCutover(live, draft), draft)) > 0; got != c.changed {
				t.Errorf("shown as changed = %v, want %v", got, c.changed)
			}
		})
	}
}

func TestAlignPreCutoverLeavesTheLiveManifestAlone(t *testing.T) {
	live := manifestOf(cutoverRule(1, "r", policy.Log, true))
	before := live.Policies[0].Hash
	bundle.AlignPreCutover(live, manifestOf(cutoverRule(1, "r", policy.Log, false)))
	if live.Policies[0].Hash != before {
		t.Error("AlignPreCutover modified the manifest it was given")
	}
}
