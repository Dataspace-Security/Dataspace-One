package people

import (
	"bytes"
	"regexp"
	"testing"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, KeyBytes) }

func TestAPseudonymIsStablePerTenantAndUnrelatedAcrossTenants(t *testing.T) {
	a := Pseudonym(key(1), `CORP\A.Sharma`)
	if !regexp.MustCompile(`^User [0-9A-F]{6}$`).MatchString(a) {
		t.Fatalf("pseudonym %q is not \"User\" and six hex digits", a)
	}
	if again := Pseudonym(key(1), `CORP\A.Sharma`); again != a {
		t.Errorf("the same user under the same key: %q then %q", a, again)
	}
	if same := Pseudonym(key(1), `  corp\a.sharma `); same != a {
		t.Errorf("case and surrounding space must not make a new person: %q vs %q", same, a)
	}
	if other := Pseudonym(key(2), `CORP\A.Sharma`); other == a {
		t.Error("two tenants' keys gave the same pseudonym")
	}
	if b := Pseudonym(key(1), `CORP\B.Rao`); b == a {
		t.Error("two users gave the same pseudonym")
	}
	if Pseudonym(key(1), "  ") != "" {
		t.Error("no user must stay no user")
	}
}

func TestAViewShowsNamesOnlyWhereItShould(t *testing.T) {
	plain := Plain()
	if got, p := plain.User("a.sharma", false); got != "a.sharma" || p {
		t.Errorf("plain view: %q %v", got, p)
	}

	on := View{on: true, key: key(7)}
	got, p := on.User("a.sharma", false)
	if !p || got != Pseudonym(key(7), "a.sharma") {
		t.Errorf("pseudonymous view: %q %v", got, p)
	}
	if got, p := on.User("a.sharma", true); got != "a.sharma" || p {
		t.Errorf("an opened case must show the recorded user: %q %v", got, p)
	}

	if got, p := Opaque().User("a.sharma", false); got != Hidden || !p {
		t.Errorf("a view that could not be worked out must hide the user: %q %v", got, p)
	}
}

func TestAViewMasksTheAccountNameInAHomeDirectory(t *testing.T) {
	on := View{on: true, key: key(7)}
	cases := map[string]string{
		`C:\Users\a.sharma\Documents\customers.xlsx`: `C:\Users\~\Documents\customers.xlsx`,
		`/Users/asharma/Desktop/pan.csv`:             `/Users/~/Desktop/pan.csv`,
		`/home/asharma/export.csv`:                   `/home/~/export.csv`,
		`D:\Shared\Finance\q3.xlsx`:                  `D:\Shared\Finance\q3.xlsx`,
	}
	for in, want := range cases {
		if got := on.Path(in, false); got != want {
			t.Errorf("Path(%q) = %q, want %q", in, got, want)
		}
	}
	if got := on.Path(`C:\Users\a.sharma\x`, true); got != `C:\Users\a.sharma\x` {
		t.Errorf("an opened case must show the path as recorded: %q", got)
	}
	if got := Plain().Path(`C:\Users\a.sharma\x`, false); got != `C:\Users\a.sharma\x` {
		t.Errorf("pseudonyms off must show the path as recorded: %q", got)
	}
}

func TestAPayloadNamesItsUserUnderTheView(t *testing.T) {
	on := View{on: true, key: key(7)}
	in := map[string]any{"actor_user": "a.sharma", "user": "b.rao", "channel": "usb", "count": 3}
	out := on.Payload(in)
	if out["actor_user"] != Pseudonym(key(7), "a.sharma") || out["user"] != Pseudonym(key(7), "b.rao") {
		t.Errorf("payload = %v", out)
	}
	if out["channel"] != "usb" || out["count"] != 3 {
		t.Errorf("other fields changed: %v", out)
	}
	if in["actor_user"] != "a.sharma" {
		t.Error("the caller's map was changed")
	}
	if got := Plain().Payload(in); got["actor_user"] != "a.sharma" {
		t.Error("pseudonyms off changed a payload")
	}
}

func TestMatchesFindsAPseudonymNotAName(t *testing.T) {
	on := View{on: true, key: key(7)}
	if on.Matches("a.sharma", "a.sharma") {
		t.Error("a name found its person while pseudonyms are on")
	}
	if !on.Matches("a.sharma", Pseudonym(key(7), "a.sharma")) {
		t.Error("the pseudonym did not find its person")
	}
}

func TestNewKeyNeedsASealer(t *testing.T) {
	if _, err := NewResolver(nil, nil).NewKey(t.Context()); err != ErrNoSealer {
		t.Errorf("err = %v, want ErrNoSealer", err)
	}
}
