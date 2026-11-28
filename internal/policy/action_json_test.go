package policy

import (
	"encoding/json"
	"testing"
)

func TestAnActionWithoutCreateIncidentTakesTheVerdictsDefault(t *testing.T) {
	for _, c := range []struct {
		verdict Verdict
		want    bool
	}{
		{Allow, false}, {Log, false}, {"", false},
		{Warn, true}, {Justify, true}, {Approve, true},
		{Block, true}, {Quarantine, true}, {Encrypt, true},
	} {
		var a Action
		if err := json.Unmarshal([]byte(`{"verdict":"`+string(c.verdict)+`"}`), &a); err != nil {
			t.Fatal(err)
		}
		if a.CreateIncident != c.want {
			t.Errorf("%q with no create_incident: CreateIncident = %v, want %v", c.verdict, a.CreateIncident, c.want)
		}
		if a.Verdict != c.verdict {
			t.Errorf("verdict = %q, want %q", a.Verdict, c.verdict)
		}
	}
}

func TestAnExplicitCreateIncidentIsKept(t *testing.T) {
	for _, doc := range []string{
		`{"verdict":"log","create_incident":true}`,
		`{"verdict":"block","create_incident":false}`,
	} {
		var a Action
		if err := json.Unmarshal([]byte(doc), &a); err != nil {
			t.Fatal(err)
		}
		want := a.Verdict == Log
		if a.CreateIncident != want {
			t.Errorf("%s: CreateIncident = %v, want %v", doc, a.CreateIncident, want)
		}
	}
}

func TestAPolicyDocumentRoundTripsCreateIncident(t *testing.T) {
	in := PolicyDocument{Action: Action{Verdict: Log, CreateIncident: true, NotifyUser: true, Message: "m"}}
	b, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out PolicyDocument
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	if out.Action.CreateIncident != true || !out.Action.NotifyUser || out.Action.Message != "m" {
		t.Errorf("round trip lost the action: %+v", out.Action)
	}

	// And one written by hand, nested, with the field left out.
	if err := json.Unmarshal([]byte(`{"match":{},"action":{"verdict":"block"}}`), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Action.CreateIncident {
		t.Error("a block action with no create_incident did not default to opening one")
	}
}

func TestANullActionIsLeftAlone(t *testing.T) {
	a := Action{Verdict: Block, CreateIncident: false}
	if err := a.UnmarshalJSON([]byte("null")); err != nil {
		t.Fatal(err)
	}
	if a.Verdict != Block || a.CreateIncident {
		t.Errorf("null changed the action: %+v", a)
	}
}
