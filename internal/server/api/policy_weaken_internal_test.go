package api

import (
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/policy"
)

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
