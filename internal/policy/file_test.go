package policy

import (
	"encoding/json"
	"testing"
)

// PRD 37: a policy matches the type a file's bytes show, and a name that
// disguises it, not the extension a person typed.

func fileRule(sel FileSel, verdict Verdict) Policy {
	return Policy{
		ID: "pol_file", Version: 1, Name: "file type", Enabled: true, Severity: "high",
		Match: Condition{All: []Condition{
			{Channel: []Channel{USB}},
			{File: &sel},
		}},
		Action: Action{Verdict: verdict},
	}
}

func TestATrueTypeRuleMatchesTheContentNotTheName(t *testing.T) {
	b := bundle(fileRule(FileSel{TrueTypes: []string{"xlsx", "exe"}}, Block))

	in := usbInput()
	in.TrueType = "xlsx" // whatever the file is called
	if d := Evaluate(b, in); d.Verdict != Block {
		t.Fatalf("an xlsx = %s, want block", d.Verdict)
	}
	in.TrueType = "XLSX"
	if d := Evaluate(b, in); d.Verdict != Block {
		t.Errorf("type compared case-sensitively: %s", d.Verdict)
	}
	in.TrueType = "pdf"
	if d := Evaluate(b, in); d.Verdict == Block {
		t.Error("a pdf matched a rule on xlsx and exe")
	}
	// Unknown is not any type in particular.
	in.TrueType = ""
	if d := Evaluate(b, in); d.Verdict == Block {
		t.Error("a file of unknown type matched a true_type rule")
	}
}

func TestADisguisedRuleNeedsTheEndpointToHaveDecided(t *testing.T) {
	b := bundle(fileRule(FileSel{Disguised: boolp(true)}, Block))
	in := usbInput()

	in.TrueType, in.Disguised = "xlsx", boolp(true)
	if d := Evaluate(b, in); d.Verdict != Block {
		t.Fatalf("a disguised file = %s, want block", d.Verdict)
	}
	in.Disguised = boolp(false)
	if d := Evaluate(b, in); d.Verdict == Block {
		t.Error("an honestly named file matched disguised: true")
	}
	in.Disguised = nil
	if d := Evaluate(b, in); d.Verdict == Block {
		t.Error("an undecided file matched disguised: true")
	}

	// disguised: false is "honest names only", and undecided is not honest.
	honest := bundle(fileRule(FileSel{Disguised: boolp(false)}, Block))
	if d := Evaluate(honest, in); d.Verdict == Block {
		t.Error("an undecided file matched disguised: false")
	}
}

func TestBothFileFieldsMustHold(t *testing.T) {
	b := bundle(fileRule(FileSel{TrueTypes: []string{"xlsx"}, Disguised: boolp(true)}, Block))
	in := usbInput()
	in.TrueType, in.Disguised = "xlsx", boolp(false)
	if d := Evaluate(b, in); d.Verdict == Block {
		t.Error("an honestly named xlsx matched xlsx-and-disguised")
	}
	in.Disguised = boolp(true)
	if d := Evaluate(b, in); d.Verdict != Block {
		t.Errorf("a disguised xlsx = %s, want block", d.Verdict)
	}
}

func TestAnEmptyFileSelectorMatchesNothing(t *testing.T) {
	b := bundle(fileRule(FileSel{}, Block))
	in := usbInput()
	in.TrueType, in.Disguised = "exe", boolp(true)
	if d := Evaluate(b, in); d.Verdict == Block {
		t.Error("file:{} matched")
	}
}

func TestTheFileSelectorRoundTripsAsWritten(t *testing.T) {
	raw := `{"file":{"true_type":["xlsx","pdf"],"disguised":true}}`
	var c Condition
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	if c.File == nil || len(c.File.TrueTypes) != 2 || c.File.Disguised == nil || !*c.File.Disguised {
		t.Fatalf("decoded = %+v", c.File)
	}
	out, _ := json.Marshal(c)
	if string(out) != raw {
		t.Errorf("re-encoded = %s, want %s", out, raw)
	}
}

func TestTheCacheKeySeesADisguise(t *testing.T) {
	// The same bytes under two names: the cache keys on the content hash and
	// this fingerprint, so the fingerprint must differ or the second file
	// gets the first one's verdict.
	a, b := usbInput(), usbInput()
	a.TrueType, a.Disguised = "xlsx", boolp(false)
	b.TrueType, b.Disguised = "xlsx", boolp(true)
	if a.CacheFingerprint() == b.CacheFingerprint() {
		t.Error("a disguised and an honest file share a cache key")
	}
	c := usbInput()
	c.TrueType = "xlsx"
	if c.CacheFingerprint() == a.CacheFingerprint() {
		t.Error("undecided and not-disguised share a cache key")
	}
}
