package policy

import "testing"

func TestBundleNamesAChannelOnlyExplicitly(t *testing.T) {
	b := &Bundle{Policies: []Policy{
		{Enabled: true, Match: Condition{}},
		{Enabled: false, Match: Condition{Channel: []Channel{Bluetooth}}},
		{Enabled: true, Match: Condition{Channel: []Channel{USB, Messaging}}},
	}}
	if b.Names(Bluetooth) {
		t.Error("a disabled policy named bluetooth")
	}
	if !b.Names(Messaging) || b.Names(Screenshot) {
		t.Error("messaging not named, or screenshot named by a policy with no channel list")
	}
	// The shape the API stores: one clause per node, under all. A channel
	// under a not is not named.
	stored := &Bundle{Policies: []Policy{
		{Enabled: true, Match: Condition{All: []Condition{
			{Channel: []Channel{Print}},
			{Data: &DataCondition{Label: "RESTRICTED"}},
		}}},
		{Enabled: true, Match: Condition{All: []Condition{
			{Any: []Condition{{Channel: []Channel{RDP}}}},
			{Not: &Condition{Channel: []Channel{USB}}},
		}}},
	}}
	if !stored.Names(Print) || !stored.Names(RDP) || stored.Names(USB) {
		t.Error("a channel inside all/any is named; one under not is not")
	}
	var nilB *Bundle
	if nilB.Names(USB) {
		t.Error("nil bundle")
	}
}
