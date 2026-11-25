package policy

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func grantFor(in Input) Grant {
	return Grant{
		ID: "exception:req-1", PolicyID: "pol_usb_003",
		Users: []string{in.User}, Devices: []string{in.DeviceID},
		Expires: in.At.Add(time.Hour),
	}
}

func TestAGrantWaivesItsPolicyForItsDeviceAndUser(t *testing.T) {
	in := usbInput()
	b := bundle(aadhaarToUSB()).WithGrants([]Grant{grantFor(in)})
	d := Evaluate(b, in)
	if d.Verdict != Log || d.Matched {
		t.Fatalf("decision = %+v, want the default verdict", d)
	}
	if d.PolicyID != "pol_usb_003" || d.ExceptionTicket != "exception:req-1" {
		t.Errorf("decision does not say which grant waived what: %+v", d)
	}
}

func TestAGrantDoesNotReachAnotherDeviceUserOrPolicy(t *testing.T) {
	in := usbInput()
	g := grantFor(in)
	cases := map[string]func(*Input, *Grant){
		"another device":    func(in *Input, _ *Grant) { in.DeviceID = "dev_02" },
		"another user":      func(in *Input, _ *Grant) { in.User = "someone@bank.example" },
		"another policy":    func(_ *Input, g *Grant) { g.PolicyID = "pol_other" },
		"no device named":   func(_ *Input, g *Grant) { g.Devices = nil },
		"expired":           func(in *Input, g *Grant) { in.At = g.Expires },
		"no expiry":         func(_ *Input, g *Grant) { g.Expires = time.Time{} },
		"other destination": func(_ *Input, g *Grant) { g.Domains = []string{"files.example.com"} },
	}
	for name, change := range cases {
		in, g := in, g
		change(&in, &g)
		if d := Evaluate(bundle(aadhaarToUSB()).WithGrants([]Grant{g}), in); d.Verdict != Block {
			t.Errorf("%s: verdict %q, want block", name, d.Verdict)
		}
	}
}

func TestAGrantNarrowedToADestinationCoversOnlyThat(t *testing.T) {
	in := usbInput()
	in.Channel = BrowserUpload
	p := aadhaarToUSB()
	p.Match.All[0] = Condition{Channel: []Channel{BrowserUpload}}
	g := grantFor(in)
	g.Domains = []string{"*.auditor.example"}

	in.Destination = Destination{Kind: "external", Domain: "upload.auditor.example"}
	if d := Evaluate(bundle(p).WithGrants([]Grant{g}), in); d.Verdict != Log {
		t.Errorf("to the named destination: %q, want log", d.Verdict)
	}
	in.Destination.Domain = "mail.personal.example"
	if d := Evaluate(bundle(p).WithGrants([]Grant{g}), in); d.Verdict != Block {
		t.Errorf("elsewhere: %q, want block", d.Verdict)
	}
}

// A grant for one outside recipient does not waive the rule for another one
// on the same message: the second is still outside and un-named, so the
// policy it waived still applies.
func TestAGrantDoesNotCoverASecondOutsideRecipient(t *testing.T) {
	in := usbInput()
	in.Channel = Email
	p := aadhaarToUSB()
	p.Match.All[0] = Condition{Channel: []Channel{Email}}
	b := bundle(p).WithGrants([]Grant{grantFor(in)})
	b.CorporateDomains = []string{"bank.example"}
	g := b.Grants[0]
	g.Domains = []string{"*.partner.example"}
	covered := b.WithGrants([]Grant{g})

	// Every recipient is the granted partner domain (or the organisation's
	// own): the grant covers the whole message and waives the policy.
	in.Destination = Destination{Kind: "external",
		Domain: "mail.partner.example", Recipients: []string{"mail.partner.example", "sub.partner.example", "bank.example"}}
	if d := Evaluate(covered, in); d.Verdict != Log {
		t.Errorf("fully covered: %q, want log", d.Verdict)
	}

	// A second, different outside recipient on the same message: the grant
	// does not reach it, so the policy still blocks.
	in.Destination.Recipients = []string{"mail.partner.example", "yahoo.com"}
	in.Destination.Domain = "mail.partner.example" // the first outside recipient, as classify sets it
	if d := Evaluate(covered, in); d.Verdict != Block {
		t.Errorf("grant for partner.example waived the rule for yahoo.com: %q, want block", d.Verdict)
	}
}

func TestAGrantForAnyUserOnTheDevice(t *testing.T) {
	in := usbInput()
	g := grantFor(in)
	g.Users = nil
	in.User = "another@bank.example"
	if d := Evaluate(bundle(aadhaarToUSB()).WithGrants([]Grant{g}), in); d.Verdict != Log {
		t.Errorf("verdict %q, want log", d.Verdict)
	}
}

// A grant removes its own policy from the running and nothing else: a second
// policy that also matches still decides.
func TestAGrantLeavesOtherPoliciesAlone(t *testing.T) {
	in := usbInput()
	other := aadhaarToUSB()
	other.ID, other.Action = "pol_warn_all", Action{Verdict: Warn}
	d := Evaluate(bundle(aadhaarToUSB(), other).WithGrants([]Grant{grantFor(in)}), in)
	if d.Verdict != Warn || d.PolicyID != "pol_warn_all" {
		t.Errorf("decision = %+v, want warn by the other policy", d)
	}
}

// An override that tightened the policy for this person does not undo an
// exception an approver granted them; the approver's decision is the later,
// human one.
func TestAGrantWaivesAnOverriddenPolicy(t *testing.T) {
	in := usbInput()
	b := withOverride(warnUSB(), Override{
		ID: "r1", Kind: OverrideRepeat, PolicyID: "pol_warn", Verdict: Block, Expires: in.At.Add(24 * time.Hour),
	})
	g := grantFor(in)
	g.PolicyID = "pol_warn"
	if d := Evaluate(b.WithGrants([]Grant{g}), in); d.Verdict != Log {
		t.Errorf("verdict %q, want log", d.Verdict)
	}
}

// A policy still being simulated logs either way; a grant on it changes only
// what the event says about it.
func TestAGrantOnASimulatedPolicy(t *testing.T) {
	in := usbInput()
	p := ApplyStage(aadhaarToUSB(), StageSimulate)
	d := Evaluate(bundle(p), in)
	if d.Verdict != Log || !d.Matched {
		t.Fatalf("simulated without a grant: %+v", d)
	}
	d = Evaluate(bundle(p).WithGrants([]Grant{grantFor(in)}), in)
	if d.Verdict != Log || d.Matched || d.ExceptionTicket == "" {
		t.Errorf("simulated with a grant: %+v", d)
	}
}

func TestGrantsAreNeverReadFromABundle(t *testing.T) {
	in := usbInput()
	b := bundle(aadhaarToUSB()).WithGrants([]Grant{grantFor(in)})
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "exception:req-1") {
		t.Fatalf("a grant was written into the bundle: %s", raw)
	}
	// And a bundle that tries to carry one is not believed.
	forged := strings.Replace(string(raw), `"policies"`,
		`"grants":[{"id":"x","policy_id":"pol_usb_003","devices":["dev_01"],"expires":"2099-01-01T00:00:00Z"}],"policies"`, 1)
	var back Bundle
	if err := json.Unmarshal([]byte(forged), &back); err != nil {
		t.Fatal(err)
	}
	if d := Evaluate(&back, in); d.Verdict != Block {
		t.Errorf("a grant smuggled into a bundle waived the policy: %+v", d)
	}
}

func TestGrantEpochChangesWhenAGrantLapses(t *testing.T) {
	in := usbInput()
	b := bundle(aadhaarToUSB()).WithGrants([]Grant{grantFor(in)})
	during := b.GrantEpoch(in)
	in.At = in.At.Add(2 * time.Hour)
	if during == "" || b.GrantEpoch(in) != "" {
		t.Errorf("epoch during %q, after %q", during, b.GrantEpoch(in))
	}
	if bundle(aadhaarToUSB()).WithGrants(nil).GrantEpoch(in) != "" {
		t.Error("no grants, but an epoch")
	}
}
