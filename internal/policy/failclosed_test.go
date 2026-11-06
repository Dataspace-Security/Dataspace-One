package policy

import "testing"

func fcPolicy(v Verdict, enabled, failClosed bool, match Condition) Policy {
	return Policy{
		ID: "p", Enabled: enabled, Match: match,
		Action: Action{Verdict: v, FailClosed: failClosed},
	}
}

func TestFailClosedPossible(t *testing.T) {
	usb := Condition{Channel: []Channel{USB}}
	tests := []struct {
		name    string
		bundle  *Bundle
		channel string
		want    bool
	}{
		{"nil bundle", nil, "usb", false},
		{"no policies", &Bundle{}, "usb", false},
		{"disabled policy", &Bundle{Policies: []Policy{fcPolicy(Block, false, true, usb)}}, "usb", false},
		{"fail_closed unset", &Bundle{Policies: []Policy{fcPolicy(Block, true, false, usb)}}, "usb", false},
		{"non-blocking verdict", &Bundle{Policies: []Policy{fcPolicy(Warn, true, true, usb)}}, "usb", false},
		{"channel mismatch", &Bundle{Policies: []Policy{fcPolicy(Block, true, true, usb)}}, "print", false},
		{"channel match", &Bundle{Policies: []Policy{fcPolicy(Block, true, true, usb)}}, "usb", true},
		{"quarantine blocks", &Bundle{Policies: []Policy{fcPolicy(Quarantine, true, true, usb)}}, "usb", true},
		{"no channel clause applies everywhere",
			&Bundle{Policies: []Policy{fcPolicy(Block, true, true, Condition{Data: &DataCondition{Label: "restricted"}})}},
			"network_share", true},
		{"empty condition matches nothing",
			&Bundle{Policies: []Policy{fcPolicy(Block, true, true, Condition{})}}, "usb", false},
		{"all with matching channel",
			&Bundle{Policies: []Policy{fcPolicy(Block, true, true, Condition{All: []Condition{
				usb, {Data: &DataCondition{Label: "restricted"}},
			}})}}, "usb", true},
		{"all with mismatching channel",
			&Bundle{Policies: []Policy{fcPolicy(Block, true, true, Condition{All: []Condition{
				usb, {Data: &DataCondition{Label: "restricted"}},
			}})}}, "print", false},
		{"any with one matching branch",
			&Bundle{Policies: []Policy{fcPolicy(Block, true, true, Condition{Any: []Condition{
				{Channel: []Channel{Print}}, {All: []Condition{usb, {Operation: []string{"read"}}}},
			}})}}, "usb", true},
		{"any with no matching branch",
			&Bundle{Policies: []Policy{fcPolicy(Block, true, true, Condition{Any: []Condition{
				{Channel: []Channel{Print}}, {Channel: []Channel{Email}},
			}})}}, "usb", false},
		{"not is conservatively reachable",
			&Bundle{Policies: []Policy{fcPolicy(Block, true, true, Condition{Not: &usb})}}, "usb", true},
		{"second policy applies",
			&Bundle{Policies: []Policy{
				fcPolicy(Block, true, false, usb),
				fcPolicy(Block, true, true, usb),
			}}, "usb", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := FailClosedPossible(tc.bundle, tc.channel); got != tc.want {
				t.Errorf("FailClosedPossible = %v, want %v", got, tc.want)
			}
		})
	}
}
