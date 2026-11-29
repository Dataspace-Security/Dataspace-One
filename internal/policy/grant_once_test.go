package policy

import (
	"reflect"
	"testing"
)

func logAllUSB() Policy {
	return Policy{
		ID: "pol_usb_log", Version: 1, Name: "Log every USB copy", Enabled: true, Order: 200,
		Match:  Condition{Channel: []Channel{USB}},
		Action: Action{Verdict: Log},
	}
}

// H3: a grant that waives a block is listed as used even when another,
// laxer policy also matched and decided the outcome -- the case where
// "approve once" was never spent and became a 24 h time box.
func TestAGrantIsUsedWhenAnotherPolicyAlsoMatches(t *testing.T) {
	in := usbInput()
	g := grantFor(in)
	g.Once = true
	d := Evaluate(bundle(aadhaarToUSB(), logAllUSB()).WithGrants([]Grant{g}), in)
	if d.Verdict != Log || !d.Matched || d.PolicyID != "pol_usb_log" {
		t.Fatalf("decision = %+v, want the log policy to decide", d)
	}
	if !reflect.DeepEqual(d.GrantsUsed, []string{g.ID}) {
		t.Errorf("GrantsUsed = %v, want [%s]", d.GrantsUsed, g.ID)
	}
	// And when it ends at the default.
	d = Evaluate(bundle(aadhaarToUSB()).WithGrants([]Grant{g}), in)
	if !reflect.DeepEqual(d.GrantsUsed, []string{g.ID}) {
		t.Errorf("default outcome: GrantsUsed = %v", d.GrantsUsed)
	}
}

// Two single-use grants each waiving a block are both used.
func TestTwoGrantsWaivingOneDecisionAreBothUsed(t *testing.T) {
	in := usbInput()
	second := aadhaarToUSB()
	second.ID, second.Order = "pol_usb_004", 150
	g1, g2 := grantFor(in), grantFor(in)
	g1.Once, g2.Once = true, true
	g2.ID, g2.PolicyID = "exception:req-2", second.ID
	d := Evaluate(bundle(aadhaarToUSB(), second).WithGrants([]Grant{g1, g2}), in)
	if d.Verdict != Log {
		t.Fatalf("verdict %q", d.Verdict)
	}
	if !reflect.DeepEqual(d.GrantsUsed, []string{g1.ID, g2.ID}) {
		t.Errorf("GrantsUsed = %v, want both", d.GrantsUsed)
	}
}

// A grant whose waived policy is no stricter than the outcome permitted
// nothing, so it is not used up.
func TestAGrantIsNotUsedWhenAnotherPolicyBlocksAnyway(t *testing.T) {
	in := usbInput()
	other := aadhaarToUSB()
	other.ID = "pol_usb_other"
	g := grantFor(in)
	g.Once = true
	d := Evaluate(bundle(aadhaarToUSB(), other).WithGrants([]Grant{g}), in)
	if d.Verdict != Block {
		t.Fatalf("verdict %q, want block", d.Verdict)
	}
	if len(d.GrantsUsed) != 0 {
		t.Errorf("GrantsUsed = %v, want none", d.GrantsUsed)
	}
}

// M9: a grant narrowed to a channel waives nothing on another one, so a
// paste cannot use up the "approve once" a person asked for a prompt.
func TestAGrantNarrowedToAChannelCoversOnlyThat(t *testing.T) {
	in := usbInput()
	p := aadhaarToUSB()
	p.Match.All[0] = Condition{Channel: []Channel{BrowserUpload, AIPrompt}}
	g := grantFor(in)
	g.Once, g.Channels = true, []string{string(AIPrompt)}

	in.Channel = BrowserUpload
	if d := Evaluate(bundle(p).WithGrants([]Grant{g}), in); d.Verdict != Block || len(d.GrantsUsed) != 0 {
		t.Errorf("paste: %+v, want block and no grant used", d)
	}
	in.Channel = AIPrompt
	if d := Evaluate(bundle(p).WithGrants([]Grant{g}), in); d.Verdict != Log || len(d.GrantsUsed) != 1 {
		t.Errorf("prompt: %+v, want the grant to waive it", d)
	}
}

// A time box covering the decision is used ahead of a single use.
func TestATimeBoxIsPreferredOverASingleUse(t *testing.T) {
	in := usbInput()
	once, box := grantFor(in), grantFor(in)
	once.ID, once.Once = "exception:once", true
	box.ID = "exception:box"
	d := Evaluate(bundle(aadhaarToUSB()).WithGrants([]Grant{once, box}), in)
	if !reflect.DeepEqual(d.GrantsUsed, []string{"exception:box"}) {
		t.Errorf("GrantsUsed = %v, want the time box", d.GrantsUsed)
	}
	if got := bundle(aadhaarToUSB()).WithGrants([]Grant{once, box}).WithoutGrants([]string{"exception:box"}).Grants; len(got) != 1 || got[0].ID != "exception:once" {
		t.Errorf("WithoutGrants = %+v", got)
	}
}

// L-4 (final review 2): a paste and an upload share browser_upload, so a
// grant narrowed only to the channel let a paste spend the "approve once"
// asked for an upload. A grant narrowed to an operation waives only that.
func TestAGrantNarrowedToAnOperationCoversOnlyThat(t *testing.T) {
	in := usbInput()
	p := aadhaarToUSB()
	p.Match.All[0] = Condition{Channel: []Channel{BrowserUpload}}
	g := grantFor(in)
	g.Once, g.Channels, g.Operations = true, []string{string(BrowserUpload)}, []string{"upload"}

	in.Channel, in.Operation = BrowserUpload, "paste_out"
	if d := Evaluate(bundle(p).WithGrants([]Grant{g}), in); d.Verdict != Block || len(d.GrantsUsed) != 0 {
		t.Errorf("paste: %+v, want block and no grant used", d)
	}
	in.Operation = "upload"
	if d := Evaluate(bundle(p).WithGrants([]Grant{g}), in); d.Verdict != Log || len(d.GrantsUsed) != 1 {
		t.Errorf("upload: %+v, want the grant to waive it", d)
	}
	// A grant from an older agent's request names no operation: any.
	g.Operations = nil
	in.Operation = "paste_out"
	if d := Evaluate(bundle(p).WithGrants([]Grant{g}), in); len(d.GrantsUsed) != 1 {
		t.Errorf("no operation named: %+v, want the grant to waive a paste too", d)
	}
}
