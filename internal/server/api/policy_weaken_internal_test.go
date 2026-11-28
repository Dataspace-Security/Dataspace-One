package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/google/uuid"
)

// policyWeakening is the one ranking every policy path uses.
func TestPolicyWeakening(t *testing.T) {
	s := &Server{}
	stored, _ := json.Marshal(policy.PolicyDocument{
		Match:  policy.Condition{Channel: []policy.Channel{policy.USB, policy.Print}},
		Action: policy.Action{Verdict: policy.Block},
	})
	storedWarn, _ := json.Marshal(policy.PolicyDocument{
		Match:  policy.Condition{Channel: []policy.Channel{policy.USB}},
		Action: policy.Action{Verdict: policy.Warn},
	})
	on := storedPolicy{Name: "P", Enabled: true, Stage: "enforce", Document: stored}
	doc := func(verdict policy.Verdict, channels ...policy.Channel) *policy.PolicyDocument {
		return &policy.PolicyDocument{Match: policy.Condition{Channel: channels}, Action: policy.Action{Verdict: verdict}}
	}
	for name, c := range map[string]struct {
		before storedPolicy
		after  policyAfter
		want   string
	}{
		"unchanged":              {on, policyAfter{Enabled: true, Stage: "enforce", Document: doc(policy.Block, policy.USB, policy.Print)}, ""},
		"no document, no change": {on, policyAfter{Enabled: true, Stage: "enforce"}, ""},
		"disabled":               {on, policyAfter{Enabled: false, Stage: "enforce"}, "P: disabled"},
		"enforce -> notify":      {on, policyAfter{Enabled: true, Stage: "notify"}, "P: stage enforce -> notify"},
		"an empty stage is enforce": {storedPolicy{Name: "P", Enabled: true, Stage: ""},
			policyAfter{Enabled: true, Stage: "simulate"}, "P: stage enforce -> simulate"},
		"verdict down": {on, policyAfter{Enabled: true, Stage: "enforce", Document: doc(policy.Warn, policy.USB, policy.Print)},
			"P: verdict block -> warn"},
		"match narrowed": {on, policyAfter{Enabled: true, Stage: "enforce", Document: doc(policy.Block, policy.USB)},
			"P: channel print removed"},
		"strengthened": {storedPolicy{Name: "P", Enabled: true, Stage: "notify", Document: stored},
			policyAfter{Enabled: true, Stage: "enforce", Document: doc(policy.Block, policy.USB, policy.Print, policy.Email)}, ""},
		"verdict up": {storedPolicy{Name: "P", Enabled: true, Stage: "enforce", Document: storedWarn},
			policyAfter{Enabled: true, Stage: "enforce", Document: doc(policy.Block, policy.USB)}, ""},
		"a disabled policy is not asked": {storedPolicy{Name: "P", Enabled: false, Stage: "enforce", Document: stored},
			policyAfter{Enabled: false, Stage: "simulate", Document: doc(policy.Log)}, ""},
		"a simulating policy is not asked": {storedPolicy{Name: "P", Enabled: true, Stage: "simulate", Document: stored},
			policyAfter{Enabled: false, Stage: "simulate", Document: doc(policy.Log)}, ""},
	} {
		got, err := s.policyWeakening(context.Background(), uuid.Nil, c.before, c.after)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(got, "; ") != c.want {
			t.Errorf("%s: policyWeakening = %q, want %q", name, strings.Join(got, "; "), c.want)
		}
	}
}

func TestMatchNarrowing(t *testing.T) {
	base := policy.Condition{All: []policy.Condition{
		{Channel: []policy.Channel{policy.BrowserUpload, policy.Email}},
		{Data: &policy.DataCondition{Detector: "aadhaar"}},
		{Destination: &policy.DestinationSel{Domains: []string{"*.dropbox.com", "*.box.com"}}},
	}}
	with := func(fn func(c *policy.Condition)) policy.Condition {
		c := policy.Condition{All: []policy.Condition{
			{Channel: append([]policy.Channel(nil), base.All[0].Channel...)},
			{Data: &policy.DataCondition{Detector: base.All[1].Data.Detector}},
			{Destination: &policy.DestinationSel{Domains: append([]string(nil), base.All[2].Destination.Domains...)}},
		}}
		fn(&c)
		return c
	}
	for name, c := range map[string]struct {
		next    policy.Condition
		unknown []string
		want    string
	}{
		"unchanged":       {with(func(*policy.Condition) {}), nil, ""},
		"a channel added": {with(func(c *policy.Condition) { c.All[0].Channel = append(c.All[0].Channel, policy.AIPrompt) }), nil, ""},
		"a domain added": {with(func(c *policy.Condition) {
			c.All[2].Destination.Domains = append(c.All[2].Destination.Domains, "*.wetransfer.com")
		}), nil, ""},
		"a channel removed":   {with(func(c *policy.Condition) { c.All[0].Channel = c.All[0].Channel[:1] }), nil, "channel email removed"},
		"the detector gone":   {with(func(c *policy.Condition) { c.All = append(c.All[:1], c.All[2]) }), nil, "detector aadhaar removed"},
		"a detector swapped":  {with(func(c *policy.Condition) { c.All[1].Data.Detector = "pan" }), nil, "detector aadhaar removed"},
		"a domain removed":    {with(func(c *policy.Condition) { c.All[2].Destination.Domains = c.All[2].Destination.Domains[1:] }), nil, "destination domain *.dropbox.com removed"},
		"an unknown detector": {with(func(*policy.Condition) {}), []string{"custom_nosuch"}, "detector custom_nosuch is not defined, so the rule cannot fire"},
	} {
		got := strings.Join(matchNarrowing(base, c.next, c.unknown), "; ")
		if got != c.want {
			t.Errorf("%s: matchNarrowing = %q, want %q", name, got, c.want)
		}
	}
}

func TestOnlyAPolicyThatIsOnIsAskedAboutItsMatch(t *testing.T) {
	for _, c := range []struct {
		enabled bool
		stage   string
		want    bool
	}{
		{true, "enforce", true}, {true, "notify", true}, {true, "", true},
		{true, "simulate", false}, {false, "enforce", false},
	} {
		if got := policyIsOn(c.enabled, c.stage); got != c.want {
			t.Errorf("policyIsOn(%v, %q) = %v, want %v", c.enabled, c.stage, got, c.want)
		}
	}
}
