package policy

import (
	"slices"
	"testing"
)

// alphaMapped is a workspace that verified alpha.example and mapped the
// Windows domain ALPHA to it.
var alphaMapped = IdentityDomains{"alpha": "alpha.example"}

func TestIdentityMatchesTheFormsEndpointsReport(t *testing.T) {
	cases := []struct {
		entry, reported string
		domains         IdentityDomains
		want            bool
	}{
		// Exact forms always match, mapped or not.
		{"neha.s@alpha.example", "neha.s@alpha.example", nil, true},
		{"neha.s@alpha.example", "NEHA.S@Alpha.Example", nil, true},
		{`ALPHA\neha.s`, `ALPHA\neha.s`, nil, true},
		{`ALPHA\neha.s`, `alpha\NEHA.S`, nil, true},
		{"neha.s", "neha.s", nil, true},
		// DOMAIN\name and an address: only through the mapping.
		{"neha.s@alpha.example", `ALPHA\neha.s`, alphaMapped, true},
		{"neha.s@alpha.example", `alpha\NEHA.S`, alphaMapped, true},
		{`ALPHA\neha.s`, "neha.s@alpha.example", alphaMapped, true},
		{"neha.s@alpha.example", `ALPHA\neha.s`, nil, false},
		{"neha.s@alpha.example", `ALPHA\neha.s`, IdentityDomains{"alpha": "other.example"}, false},
		{"neha.s@alpha.example", `BETA\neha.s`, alphaMapped, false},
		{"neha.s@alpha.example", `ALPHA\ravi.k`, alphaMapped, false},
		{"neha.s@alpha.example", `AzureAD\NehaSharma`, alphaMapped, false},
		// A bare login never matches anything but itself.
		{"neha.s@alpha.example", "neha.s", alphaMapped, false},
		{"neha.s@alpha.example", "Neha.S", alphaMapped, false},
		{`ALPHA\neha.s`, "neha.s", alphaMapped, false},
		{"neha.s", `ALPHA\neha.s`, alphaMapped, false},
		{"neha.s", "neha.s@alpha.example", alphaMapped, false},
		// Different qualifiers of the same kind are different accounts.
		{"neha.s@alpha.example", "neha.s@other.example", alphaMapped, false},
		{`ALPHA\neha.s`, `BETA\neha.s`, IdentityDomains{"alpha": "alpha.example", "beta": "alpha.example"}, false},
		{"neha.s@alpha.example", "nehas", alphaMapped, false},
		{"neha.s@alpha.example", "", alphaMapped, false},
		{"", "neha.s", alphaMapped, false},
	}
	for _, c := range cases {
		if got := IdentityMatches(c.entry, c.reported, c.domains); got != c.want {
			t.Errorf("IdentityMatches(%q, %q, %v) = %v, want %v", c.entry, c.reported, c.domains, got, c.want)
		}
	}
}

// NEW-H2 (final review 2): the round-1 rule matched any DOMAIN\name or bare
// login whose login equalled an address's prefix, whatever the domain. A
// local account on a laptop, or a namesake in another directory, then
// matched an exception carve-out and waived the block.
func TestACarveOutIsNotWidenedToOtherAccountsWithTheSameLogin(t *testing.T) {
	carve := func(user string) *Bundle {
		p := Policy{ID: "usb", Enabled: true, Action: Action{Verdict: Block},
			Match:      Condition{Channel: []Channel{USB}},
			Exceptions: []Exception{{Subject: Subject{Users: []string{user}}}}}
		b := bundle(p)
		b.IdentityDomains = IdentityDomains{"corp": "corp.example"}
		return b
	}
	for _, c := range []struct {
		name, carveOut, reported string
		want                     Verdict
	}{
		// The CFO's local account on their own laptop: Windows reports
		// LAPTOP-7\cfo, macOS and Linux a bare "cfo". Neither is the CFO.
		{"local Windows account", "cfo@corp.example", `LAPTOP-7\cfo`, Block},
		{"local Mac/Linux account", "cfo@corp.example", "cfo", Block},
		// A namesake in a subsidiary's directory, which nobody mapped.
		{"other directory", "j.smith@corp.example", `SUBSID\j.smith`, Block},
		// A typed DOMAIN\name against a bare local login.
		{"bare local admin", `CORP\admin`, "admin", Block},
		{"local Administrator", "admin@corp.example", `WIN-PC\Admin`, Block},
		// The CFO themself, signed in to the mapped domain: carved out.
		{"the CFO on the corporate domain", "cfo@corp.example", `CORP\cfo`, Log},
		{"the CFO by address", "cfo@corp.example", "CFO@corp.example", Log},
	} {
		in := Input{Channel: USB, User: c.reported}
		if d := Evaluate(carve(c.carveOut), in); d.Verdict != c.want {
			t.Errorf("%s: carve-out for %q, user %q: verdict %q, want %q", c.name, c.carveOut, c.reported, d.Verdict, c.want)
		}
	}

	// SUBSID\j.smith is j.smith@corp.example only once SUBSID is mapped to
	// corp.example.
	b := carve("j.smith@corp.example")
	b.IdentityDomains["subsid"] = "corp.example"
	if d := Evaluate(b, Input{Channel: USB, User: `SUBSID\j.smith`}); d.Verdict != Log {
		t.Errorf("SUBSID mapped to corp.example: verdict %q, want log (carved out)", d.Verdict)
	}
}

// A "not" exclusion fails closed the same way: excluding cfo@corp.example
// does not exclude LAPTOP-7\cfo.
func TestANotExclusionDoesNotExcludeALocalNamesake(t *testing.T) {
	p := Policy{ID: "usb", Enabled: true, Action: Action{Verdict: Block},
		Match: Condition{All: []Condition{
			{Channel: []Channel{USB}},
			{Not: &Condition{Subject: &Subject{Users: []string{"cfo@corp.example"}}}},
		}}}
	b := bundle(p)
	b.IdentityDomains = IdentityDomains{"corp": "corp.example"}
	if d := Evaluate(b, Input{Channel: USB, User: `LAPTOP-7\cfo`}); d.Verdict != Block {
		t.Errorf("LAPTOP-7\\cfo under not(cfo@corp.example): verdict %q, want block", d.Verdict)
	}
	if d := Evaluate(b, Input{Channel: USB, User: `CORP\cfo`}); d.Verdict == Block {
		t.Error("CORP\\cfo (mapped) was not excluded")
	}
}

func TestIdentityFormsAreWhatIdentityMatchesMatches(t *testing.T) {
	domains := IdentityDomains{"corp": "corp.example", "corp2": "corp.example"}
	got := IdentityForms(" JDoe@Corp.Example ", domains)
	slices.Sort(got)
	want := []string{`corp2\jdoe`, `corp\jdoe`, "jdoe@corp.example"}
	if !slices.Equal(got, want) {
		t.Errorf("IdentityForms(address) = %v, want %v", got, want)
	}
	if got := IdentityForms(`CORP\jdoe`, domains); !slices.Equal(got, []string{`corp\jdoe`, "jdoe@corp.example"}) {
		t.Errorf("IdentityForms(DOMAIN\\name) = %v", got)
	}
	if got := IdentityForms(`LAPTOP-7\jdoe`, domains); !slices.Equal(got, []string{`laptop-7\jdoe`}) {
		t.Errorf("IdentityForms(unmapped) = %v", got)
	}
	if got := IdentityForms("jdoe", domains); !slices.Equal(got, []string{"jdoe"}) {
		t.Errorf("IdentityForms(bare) = %v", got)
	}
	for _, f := range IdentityForms("jdoe@corp.example", domains) {
		if !IdentityMatches("jdoe@corp.example", f, domains) {
			t.Errorf("form %q is not matched by IdentityMatches", f)
		}
	}
}

// H4: a policy scoped to a directory group, expanded to the members'
// addresses, matches a member on an endpoint under a mapped form, and a
// "not group" exclusion excludes them. A bare login is not the member.
func TestADirectoryGroupMatchesItsMembersOnEndpoints(t *testing.T) {
	const finance = "6f1c2c1e-0000-4000-8000-000000000001"
	p := aadhaarToUSB()
	p.Match.All = append(p.Match.All, Condition{Subject: &Subject{Groups: []string{finance}}})
	ExpandDirectoryGroups(&p, map[string][]string{finance: {"neha.s@alpha.example"}})
	mapped := func(p Policy) *Bundle {
		b := bundle(p)
		b.IdentityDomains = alphaMapped
		return b
	}

	for _, user := range []string{`ALPHA\neha.s`, "neha.s@alpha.example"} {
		in := usbInput()
		in.User = user
		if d := Evaluate(mapped(p), in); d.Verdict != Block {
			t.Errorf("member reported as %q: verdict %q, want block", user, d.Verdict)
		}
	}
	for _, user := range []string{`ALPHA\ravi.k`, "neha.s", `LAPTOP-1\neha.s`} {
		in := usbInput()
		in.User = user
		if d := Evaluate(mapped(p), in); d.Verdict == Block {
			t.Errorf("%q is not the member, and was blocked", user)
		}
	}
	// Unmapped, the Windows form is not the member either.
	in := usbInput()
	in.User = `ALPHA\neha.s`
	if d := Evaluate(bundle(p), in); d.Verdict == Block {
		t.Error("ALPHA\\neha.s matched with no mapping")
	}

	ex := aadhaarToUSB()
	ex.Match.All = append(ex.Match.All, Condition{Not: &Condition{Subject: &Subject{Groups: []string{finance}}}})
	ExpandDirectoryGroups(&ex, map[string][]string{finance: {"neha.s@alpha.example"}})
	in = usbInput()
	in.User = `ALPHA\neha.s`
	if d := Evaluate(mapped(ex), in); d.Verdict == Block {
		t.Error("an excluded member reported as a mapped DOMAIN\\name was not excluded")
	}
}
