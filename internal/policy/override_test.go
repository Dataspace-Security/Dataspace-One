package policy

import (
	"encoding/json"
	"testing"
	"time"
)

func warnUSB() Policy {
	p := aadhaarToUSB()
	p.ID = "pol_warn"
	p.Action = Action{Verdict: Warn}
	return p
}

func justifyUSB() Policy {
	p := aadhaarToUSB()
	p.ID = "pol_justify"
	p.Action = Action{Verdict: Justify, Message: "Tell us why"}
	return p
}

func withOverride(p Policy, o ...Override) *Bundle {
	b := bundle(p)
	b.Overrides = o
	return b
}

// A watch that holds a group's Warn rule at Block does exactly that while it
// lasts, and tells the user.
func TestOverrideTightensWarnToBlock(t *testing.T) {
	in := usbInput()
	b := withOverride(warnUSB(), Override{
		ID: "w1", Kind: OverrideWatchlist, PolicyID: "pol_warn", Verdict: Block,
		Expires: in.At.Add(30 * 24 * time.Hour),
	})
	d := Evaluate(b, in)
	if d.Verdict != Block || d.PolicyID != "pol_warn" {
		t.Fatalf("decision = %+v, want block by pol_warn", d)
	}
	if !d.NotifyUser || d.Message == "" {
		t.Errorf("a block raised by an override must tell the user: %+v", d)
	}
	// The bundle's own policy is untouched: Evaluate works on a copy.
	if b.Policies[0].Action.Verdict != Warn {
		t.Errorf("Evaluate mutated the bundle: %q", b.Policies[0].Action.Verdict)
	}
}

// An override naming a weaker verdict than its policy is inert. Nothing a
// server puts in Overrides can loosen a rule.
func TestOverrideNeverLoosens(t *testing.T) {
	in := usbInput()
	for _, weaker := range []Verdict{Allow, Log, Warn, Justify, "", "bogus"} {
		b := withOverride(aadhaarToUSB(), Override{
			ID: "x", PolicyID: "pol_usb_003", Verdict: weaker, Expires: in.At.Add(time.Hour),
		})
		if d := Evaluate(b, in); d.Verdict != Block {
			t.Errorf("override %q turned a block into %q", weaker, d.Verdict)
		}
	}
	// An unknown verdict never replaces even an allow.
	allow := aadhaarToUSB()
	allow.Action.Verdict = Allow
	for _, junk := range []Verdict{"", "bogus"} {
		b := withOverride(allow, Override{ID: "x", PolicyID: allow.ID, Verdict: junk, Expires: in.At.Add(time.Hour)})
		if d := Evaluate(b, in); d.Verdict != Allow {
			t.Errorf("unknown override verdict %q produced %q", junk, d.Verdict)
		}
	}
	// Exhaustively: for every pair, the result is never below the policy's own.
	all := []Verdict{Allow, Log, Warn, Justify, Approve, Encrypt, Quarantine, Block}
	for _, own := range all {
		for _, ov := range all {
			p := aadhaarToUSB()
			p.Action.Verdict = own
			b := withOverride(p, Override{ID: "x", PolicyID: p.ID, Verdict: ov, Expires: in.At.Add(time.Hour)})
			got := Evaluate(b, in).Verdict
			if VerdictRank(got) < VerdictRank(own) {
				t.Errorf("own %q + override %q = %q: looser than the policy", own, ov, got)
			}
			if got != Stricter(own, ov) {
				t.Errorf("own %q + override %q = %q, want %q", own, ov, got, Stricter(own, ov))
			}
		}
	}
}

// Expiry is checked against the decision's own clock, so a device that never
// hears from the server again lets the override lapse on time.
func TestOverrideRespectsExpiryOffline(t *testing.T) {
	in := usbInput()
	expires := in.At.Add(24 * time.Hour)
	b := withOverride(justifyUSB(), Override{
		ID: "e1", Kind: OverrideRepeat, PolicyID: "pol_justify", Verdict: Block,
		Users: []string{in.User}, Expires: expires,
	})

	// Round-trip through JSON: what the endpoint holds is the signed payload.
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var held Bundle
	if err := json.Unmarshal(raw, &held); err != nil {
		t.Fatal(err)
	}

	before := in
	before.At = expires.Add(-time.Second)
	if d := Evaluate(&held, before); d.Verdict != Block {
		t.Fatalf("before expiry: %q, want block", d.Verdict)
	}
	at := in
	at.At = expires
	if d := Evaluate(&held, at); d.Verdict != Justify {
		t.Fatalf("at expiry: %q, want the policy's own justify", d.Verdict)
	}
	if d := Evaluate(&held, at); d.Message != "Tell us why" {
		t.Errorf("message after expiry = %q", d.Message)
	}
	// An override without an end is never in force.
	b.Overrides[0].Expires = time.Time{}
	if d := Evaluate(b, before); d.Verdict != Justify {
		t.Errorf("zero expiry applied: %q", d.Verdict)
	}
}

func TestOverrideScopedToUserAndDevice(t *testing.T) {
	in := usbInput()
	b := withOverride(justifyUSB(), Override{
		ID: "e1", PolicyID: "pol_justify", Verdict: Block,
		Users: []string{"SAMIRAN@bank.example"}, Expires: in.At.Add(time.Hour),
	})
	if d := Evaluate(b, in); d.Verdict != Block {
		t.Errorf("named user (case-insensitive): %q, want block", d.Verdict)
	}
	other := in
	other.User = "someone@bank.example"
	if d := Evaluate(b, other); d.Verdict != Justify {
		t.Errorf("another user: %q, want justify", d.Verdict)
	}

	b = withOverride(warnUSB(), Override{
		ID: "w1", PolicyID: "pol_warn", Verdict: Block,
		Devices: []string{"dev_02"}, Expires: in.At.Add(time.Hour),
	})
	if d := Evaluate(b, in); d.Verdict != Warn {
		t.Errorf("unlisted device: %q, want warn", d.Verdict)
	}
	in.DeviceID = "dev_02"
	if d := Evaluate(b, in); d.Verdict != Block {
		t.Errorf("listed device: %q, want block", d.Verdict)
	}
}

// An override names one policy and touches no other, and does nothing to a
// policy still in simulate or notify.
func TestOverrideOnlyItsPolicyAndOnlyEnforcing(t *testing.T) {
	in := usbInput()
	b := withOverride(warnUSB(), Override{
		ID: "w1", PolicyID: "some_other_policy", Verdict: Block, Expires: in.At.Add(time.Hour),
	})
	if d := Evaluate(b, in); d.Verdict != Warn {
		t.Errorf("override for another policy changed this one: %q", d.Verdict)
	}

	staged := ApplyStage(aadhaarToUSB(), StageNotify) // block compiled as warn
	b = withOverride(staged, Override{
		ID: "w1", PolicyID: staged.ID, Verdict: Block, Expires: in.At.Add(time.Hour),
	})
	if d := Evaluate(b, in); d.Verdict != Warn {
		t.Errorf("override applied to a notify-stage policy: %q", d.Verdict)
	}
}

// An exception still removes its policy: the override changes the verdict of
// a policy that applies, it does not make a waived policy apply.
func TestOverrideDoesNotDefeatAnException(t *testing.T) {
	in := usbInput()
	p := warnUSB()
	p.Exceptions = []Exception{{Subject: Subject{Users: []string{in.User}}, Ticket: "CHG-1"}}
	b := withOverride(p, Override{ID: "w1", PolicyID: p.ID, Verdict: Block, Expires: in.At.Add(time.Hour)})
	if d := Evaluate(b, in); d.Verdict != Log || d.ExceptionTicket != "CHG-1" {
		t.Errorf("decision = %+v, want the exception to hold", d)
	}
}

func TestOverrideEpochChangesWhenAnOverrideLapses(t *testing.T) {
	in := usbInput()
	b := withOverride(justifyUSB(),
		Override{ID: "a", PolicyID: "pol_justify", Verdict: Block, Users: []string{in.User}, Expires: in.At.Add(time.Hour)},
		Override{ID: "b", PolicyID: "pol_justify", Verdict: Block, Users: []string{"other"}, Expires: in.At.Add(2 * time.Hour)},
	)
	if got := b.OverrideEpoch(in); got != "a/pol_justify" {
		t.Errorf("epoch = %q, want only the override that applies", got)
	}
	later := in
	later.At = in.At.Add(time.Hour)
	if got := b.OverrideEpoch(later); got != "" {
		t.Errorf("epoch after lapse = %q, want empty", got)
	}
	var none *Bundle
	if none.OverrideEpoch(in) != "" || bundle(warnUSB()).OverrideEpoch(in) != "" {
		t.Error("a bundle with no overrides has an empty epoch")
	}
}

// A bundle with no overrides marshals exactly as before the field existed.
func TestNoOverridesIsByteIdentical(t *testing.T) {
	raw, err := json.Marshal(bundle(warnUSB()))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["overrides"]; ok {
		t.Error("an empty override list must be omitted")
	}
}
