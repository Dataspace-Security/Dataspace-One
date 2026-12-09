package policy

import (
	"testing"
	"time"
)

func ap(id string, order int, v Verdict, c Condition) Policy {
	return Policy{ID: id, Name: id, Enabled: true, Order: order, Match: c, Action: Action{Verdict: v}}
}

func findings(ps ...Policy) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range Analyze(ps) {
		out[f.PolicyID] = f
	}
	return out
}

func TestAnalyzeShadowedAllowUnderBlock(t *testing.T) {
	usb := Condition{Channel: []Channel{USB}}
	carve := Condition{All: []Condition{usb, {Subject: &Subject{Users: []string{"ceo@corp.example"}}}}}
	got := findings(ap("block-usb", 10, Block, usb), ap("allow-ceo", 5, Allow, carve))
	f, ok := got["allow-ceo"]
	if !ok || f.Kind != FindingShadowed || f.OtherID != "block-usb" {
		t.Fatalf("allow-ceo not reported shadowed: %+v", got)
	}
	if _, ok := got["block-usb"]; ok {
		t.Error("the wider block is not shadowed")
	}
}

func TestAnalyzeNarrowerScopeIsNotShadowed(t *testing.T) {
	usbAadhaar := Condition{All: []Condition{{Channel: []Channel{USB}}, {Data: &DataCondition{Detector: "aadhaar"}}}}
	usbOrPrint := Condition{Channel: []Channel{USB, Print}}
	// The block covers only USB-with-Aadhaar; the warn covers more, so the
	// warn decides where the block does not match.
	if got := findings(ap("block", 1, Block, usbAadhaar), ap("warn", 2, Warn, usbOrPrint)); len(got) != 0 {
		t.Fatalf("unexpected findings: %+v", got)
	}
}

func TestAnalyzeContradictoryIdenticalScope(t *testing.T) {
	c := Condition{All: []Condition{{Channel: []Channel{Email}}, {Data: &DataCondition{Label: "restricted"}}}}
	got := Analyze([]Policy{ap("a", 1, Log, c), ap("b", 2, Block, c)})
	if len(got) != 1 || got[0].Kind != FindingContradictory || got[0].PolicyID != "a" || got[0].OtherID != "b" {
		t.Fatalf("got %+v", got)
	}
}

func TestAnalyzeEqualVerdictOrderDecides(t *testing.T) {
	c := Condition{Channel: []Channel{USB}}
	narrow := Condition{All: []Condition{c, {Operation: []string{"write"}}}}
	got := findings(ap("first", 1, Block, c), ap("second", 2, Block, narrow))
	if got["second"].Kind != FindingShadowed {
		t.Fatalf("got %+v", got)
	}
	// Reversed order: the narrow one decides first for its operations.
	if got := findings(ap("first", 2, Block, c), ap("second", 1, Block, narrow)); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
}

func TestAnalyzeExceptionsAndSchedulesAndDisabled(t *testing.T) {
	c := Condition{Channel: []Channel{USB}}
	strict := ap("strict", 1, Block, c)
	strict.Exceptions = []Exception{{Subject: Subject{Users: []string{"x"}}}}
	if got := findings(strict, ap("lax", 2, Warn, c)); len(got) != 0 {
		t.Errorf("a rule with exceptions does not always decide: %+v", got)
	}
	from := time.Now().Add(24 * time.Hour)
	later := ap("later", 1, Block, c)
	later.ActiveFrom = &from
	if got := findings(later, ap("now", 2, Warn, c)); len(got) != 0 {
		t.Errorf("a scheduled rule does not cover an unscheduled one: %+v", got)
	}
	off := ap("off", 1, Block, c)
	off.Enabled = false
	if got := findings(off, ap("on", 2, Warn, c)); len(got) != 0 {
		t.Errorf("disabled rules decide nothing: %+v", got)
	}
}

func TestImpliesShapes(t *testing.T) {
	usb := Condition{Channel: []Channel{USB}}
	cases := []struct {
		name string
		y, x Condition
		want bool
	}{
		{"channel subset", usb, Condition{Channel: []Channel{USB, Print}}, true},
		{"channel superset", Condition{Channel: []Channel{USB, Print}}, usb, false},
		{"and narrows", Condition{All: []Condition{usb, {Operation: []string{"write"}}}}, usb, true},
		{"or of covered", Condition{Any: []Condition{usb, {Channel: []Channel{Print}}}}, Condition{Channel: []Channel{USB, Print}}, true},
		{"detector bar", Condition{Data: &DataCondition{Detector: "pan", MinCount: 5}}, Condition{Data: &DataCondition{Detector: "pan", MinCount: 2}}, true},
		{"detector bar reversed", Condition{Data: &DataCondition{Detector: "pan", MinCount: 2}}, Condition{Data: &DataCondition{Detector: "pan", MinCount: 5}}, false},
		{"risk band", Condition{Risk: &RiskSel{MinBand: "critical"}}, Condition{Risk: &RiskSel{MinBand: "high"}}, true},
		{"not flips", Condition{Not: &Condition{Channel: []Channel{USB, Print}}}, Condition{Not: &usb}, true},
		{"empty", Condition{}, usb, false},
		{"different kinds", usb, Condition{Operation: []string{"write"}}, false},
	}
	for _, tc := range cases {
		if got := implies(tc.y, tc.x); got != tc.want {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
}
