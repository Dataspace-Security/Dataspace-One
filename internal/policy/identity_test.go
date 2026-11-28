package policy

import "testing"

func TestIdentityMatchesTheFormsEndpointsReport(t *testing.T) {
	cases := []struct {
		entry, reported string
		want            bool
	}{
		{"neha.s@alpha.example", "neha.s@alpha.example", true},
		{"neha.s@alpha.example", "NEHA.S@Alpha.Example", true},
		{"neha.s@alpha.example", `ALPHA\neha.s`, true},
		{"neha.s@alpha.example", `alpha\NEHA.S`, true},
		{"neha.s@alpha.example", "neha.s", true},
		{"neha.s@alpha.example", "Neha.S", true},
		{"neha.s@alpha.example", "neha.s@other.example", false}, // another domain's account
		{"neha.s@alpha.example", `AzureAD\NehaSharma`, false},
		{"neha.s@alpha.example", "nehas", false},
		{"neha.s@alpha.example", "", false},
		{`ALPHA\neha.s`, `ALPHA\neha.s`, true},
		{`ALPHA\neha.s`, `BETA\neha.s`, false},
		{`ALPHA\neha.s`, "neha.s", true},
		{"neha.s", `ALPHA\neha.s`, true},
		{"neha.s", "neha.s@alpha.example", true},
		{"", "neha.s", false},
	}
	for _, c := range cases {
		if got := IdentityMatches(c.entry, c.reported); got != c.want {
			t.Errorf("IdentityMatches(%q, %q) = %v, want %v", c.entry, c.reported, got, c.want)
		}
	}
}

// H4: a policy scoped to a directory group, expanded to the members'
// addresses, matches a member on a Windows, macOS or Linux endpoint, and a
// "not group" exclusion excludes them.
func TestADirectoryGroupMatchesItsMembersOnEndpoints(t *testing.T) {
	const finance = "6f1c2c1e-0000-4000-8000-000000000001"
	p := aadhaarToUSB()
	p.Match.All = append(p.Match.All, Condition{Subject: &Subject{Groups: []string{finance}}})
	ExpandDirectoryGroups(&p, map[string][]string{finance: {"neha.s@alpha.example"}})

	for _, user := range []string{`ALPHA\neha.s`, "neha.s", "neha.s@alpha.example"} {
		in := usbInput()
		in.User = user
		if d := Evaluate(bundle(p), in); d.Verdict != Block {
			t.Errorf("member reported as %q: verdict %q, want block", user, d.Verdict)
		}
	}
	in := usbInput()
	in.User = `ALPHA\ravi.k`
	if d := Evaluate(bundle(p), in); d.Verdict == Block {
		t.Error("a non-member was blocked")
	}

	ex := aadhaarToUSB()
	ex.Match.All = append(ex.Match.All, Condition{Not: &Condition{Subject: &Subject{Groups: []string{finance}}}})
	ExpandDirectoryGroups(&ex, map[string][]string{finance: {"neha.s@alpha.example"}})
	in = usbInput()
	in.User = `ALPHA\neha.s`
	if d := Evaluate(bundle(ex), in); d.Verdict == Block {
		t.Error("an excluded member reported as DOMAIN\\name was not excluded")
	}
}
