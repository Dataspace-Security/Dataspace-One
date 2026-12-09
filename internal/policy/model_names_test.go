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
	var nilB *Bundle
	if nilB.Names(USB) {
		t.Error("nil bundle")
	}
}
