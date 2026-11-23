package coverage

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/bundle"
)

func manifestOf(t *testing.T, ps ...policy.Policy) bundle.Manifest {
	t.Helper()
	var m bundle.Manifest
	for _, p := range ps {
		rule, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		m.Policies = append(m.Policies, bundle.ManifestPolicy{ID: p.ID, Name: p.Name, Version: p.Version, Rule: rule})
	}
	return m
}

func rule(id string, match policy.Condition) policy.Policy {
	return policy.Policy{ID: id, Name: "rule " + id, Version: 2, Enabled: true, Severity: "high",
		Match: match, Action: policy.Action{Verdict: policy.Block}}
}

func byID(ps []AppliedPolicy, id string) AppliedPolicy {
	for _, p := range ps {
		if p.ID == id {
			return p
		}
	}
	return AppliedPolicy{}
}

var laptop = Target{DeviceID: "dev-1", OS: OSWindows, Scope: "Finance", At: now}

func TestEffectiveReadsStageVerdictChannelsAndData(t *testing.T) {
	staged := policy.ApplyStage(rule("p1", policy.Condition{All: []policy.Condition{
		{Channel: []policy.Channel{policy.USB, policy.BrowserUpload}},
		{Any: []policy.Condition{
			{Data: &policy.DataCondition{Detector: "aadhaar"}},
			{Data: &policy.DataCondition{Dataset: "customers"}},
		}},
	}}), policy.StageNotify)

	got := Effective(manifestOf(t, staged), laptop)
	if len(got) != 1 {
		t.Fatalf("policies = %+v", got)
	}
	p := got[0]
	if p.Stage != "notify" || p.Verdict != "warn" || p.IntendedVerdict != "block" {
		t.Errorf("stage/verdict = %s %s %s", p.Stage, p.Verdict, p.IntendedVerdict)
	}
	if !slices.Equal(p.Channels, []string{"usb", "browser_upload"}) {
		t.Errorf("channels = %v", p.Channels)
	}
	if !slices.Equal(p.DataTypes, []string{"aadhaar", "dataset: customers"}) {
		t.Errorf("data = %v", p.DataTypes)
	}
	if p.Applies != AppliesYes || p.Scope != "Finance" || p.Name != "rule p1" {
		t.Errorf("applies = %+v", p)
	}

	enforcing := Effective(manifestOf(t, rule("p2", policy.Condition{Channel: []policy.Channel{policy.Print}})), laptop)[0]
	if enforcing.Stage != "enforce" || enforcing.Verdict != "block" || enforcing.IntendedVerdict != "" {
		t.Errorf("an enforcing rule reads as %+v", enforcing)
	}
}

func TestDeviceSelectorsDecideWhetherARuleAppliesHere(t *testing.T) {
	m := manifestOf(t,
		rule("this-one", policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.USB}},
			{Device: &policy.DeviceSel{IDs: []string{"DEV-1"}}},
		}}),
		rule("other-machine", policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.USB}},
			{Device: &policy.DeviceSel{IDs: []string{"dev-2"}}},
		}}),
		rule("mac-only", policy.Condition{Device: &policy.DeviceSel{OS: []string{"darwin"}}}),
		rule("windows", policy.Condition{Device: &policy.DeviceSel{OS: []string{"windows"}}}),
		rule("nested", policy.Condition{Any: []policy.Condition{
			{Channel: []policy.Channel{policy.Print}},
			{Device: &policy.DeviceSel{IDs: []string{"dev-2"}}},
		}}),
	)
	got := Effective(m, laptop)

	for id, want := range map[string]string{
		"this-one": AppliesYes, "other-machine": AppliesNo, "mac-only": AppliesNo,
		"windows": AppliesYes, "nested": AppliesConditional,
	} {
		if p := byID(got, id); p.Applies != want {
			t.Errorf("%s applies = %q, want %q (%v)", id, p.Applies, want, p.Reasons)
		}
	}
	if r := byID(got, "mac-only").Reasons; len(r) != 1 || r[0] != "only on macOS" {
		t.Errorf("mac-only reasons = %v", r)
	}
	// What applies is listed first; what cannot fire here last.
	if got[0].Applies != AppliesYes || got[len(got)-1].Applies != AppliesNo {
		t.Errorf("order = %v", got)
	}
}

func TestUserSelectorsAreConditionalOnADeviceAndDecisiveForAPerson(t *testing.T) {
	m := manifestOf(t,
		rule("priya", policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.Email}},
			{Subject: &policy.Subject{Users: []string{`BANK\priya`}}},
		}}),
		rule("ravi", policy.Condition{Subject: &policy.Subject{Users: []string{"ravi@bank.example"}}}),
		rule("everyone", policy.Condition{Channel: []policy.Channel{policy.Print}}),
		rule("windows", policy.Condition{Device: &policy.DeviceSel{OS: []string{"windows"}}}),
	)

	onDevice := Effective(m, laptop)
	if p := byID(onDevice, "priya"); p.Applies != AppliesConditional || !strings.Contains(p.Reasons[0], `BANK\priya`) {
		t.Errorf("on a device a user rule is conditional: %+v", p)
	}

	person := Target{Person: "Priya@bank.example", Scope: "All devices", At: now}
	forPriya := Effective(m, person)
	if p := byID(forPriya, "priya"); p.Applies != AppliesYes || !NamesPerson(p) {
		t.Errorf("a rule naming the person by account name: %+v", p)
	}
	if p := byID(forPriya, "ravi"); p.Applies != AppliesNo {
		t.Errorf("a rule for somebody else: %+v", p)
	}
	if p := byID(forPriya, "everyone"); p.Applies != AppliesYes || NamesPerson(p) {
		t.Errorf("a rule for everyone: %+v", p)
	}
	if p := byID(forPriya, "windows"); p.Applies != AppliesConditional {
		t.Errorf("a device rule, read for a person: %+v", p)
	}
}

func TestExceptionsCarveOutTheTargetUntilTheyExpire(t *testing.T) {
	later := now.Add(48 * time.Hour)
	earlier := now.Add(-time.Hour)
	p := rule("ex", policy.Condition{Channel: []policy.Channel{policy.USB}})
	p.Exceptions = []policy.Exception{
		{Device: policy.DeviceSel{IDs: []string{"dev-1"}}, Expires: &later, Reason: "migration"},
	}
	got := Effective(manifestOf(t, p), laptop)[0]
	if got.Applies != AppliesNo || !strings.Contains(got.Reasons[0], "exception covers this device until") {
		t.Errorf("active device exception: %+v", got)
	}

	p.Exceptions[0].Expires = &earlier
	if got := Effective(manifestOf(t, p), laptop)[0]; got.Applies != AppliesYes {
		t.Errorf("expired exception still applied: %+v", got)
	}

	p.Exceptions = []policy.Exception{{Subject: policy.Subject{Users: []string{"ravi"}}}}
	if got := Effective(manifestOf(t, p), laptop)[0]; got.Applies != AppliesConditional {
		t.Errorf("an exception for a person, read on a device: %+v", got)
	}
	if got := Effective(manifestOf(t, p), Target{Person: "ravi@bank.example", At: now})[0]; got.Applies != AppliesNo {
		t.Errorf("an exception for the person themselves: %+v", got)
	}
}

func TestAnUnreadableRuleIsShownNotDropped(t *testing.T) {
	m := bundle.Manifest{Policies: []bundle.ManifestPolicy{{ID: "bad", Name: "mangled", Version: 1, Rule: json.RawMessage(`{`)}}}
	got := Effective(m, laptop)
	if len(got) != 1 || got[0].Name != "mangled" || got[0].Applies != AppliesConditional {
		t.Fatalf("got %+v", got)
	}
	if got[0].Channels == nil || got[0].DataTypes == nil {
		t.Error("nil slices serialise as null; the console expects lists")
	}
}
