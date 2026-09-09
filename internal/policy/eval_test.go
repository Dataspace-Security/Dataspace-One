package policy

import (
	"testing"
	"time"
)

func aadhaarToUSB() Policy {
	return Policy{
		ID: "pol_usb_003", Version: 1, Name: "Block Aadhaar to removable media",
		Enabled: true, Severity: "high", Order: 100,
		Match: Condition{All: []Condition{
			{Channel: []Channel{USB}},
			{Data: &DataCondition{Detector: "aadhaar", MinCount: 1, MinConfidence: 0.8}},
		}},
		Action: Action{Verdict: Block, CreateIncident: true, NotifyUser: true},
	}
}

func usbInput() Input {
	return Input{
		At:          time.Date(2026, 9, 9, 15, 32, 0, 0, time.UTC),
		Channel:     USB,
		Label:       "RESTRICTED",
		Counts:      map[string]int{"aadhaar": 412},
		Confidence:  map[string]float64{"aadhaar": 0.95},
		User:        "samiran@bank.example",
		Groups:      []string{"retail-ops"},
		DeviceID:    "dev_01",
		Destination: Destination{Kind: "removable", USBVID: "0781"},
	}
}

func bundle(p ...Policy) *Bundle {
	return &Bundle{Version: 1, Policies: p, DefaultVerdict: Log, FailOpen: true}
}

func TestBlocksOnMatch(t *testing.T) {
	d := Evaluate(bundle(aadhaarToUSB()), usbInput())

	if d.Verdict != Block {
		t.Fatalf("verdict = %q, want block", d.Verdict)
	}
	if !d.Matched || d.PolicyID != "pol_usb_003" || d.PolicyVersion != 1 {
		t.Errorf("decision does not identify the deciding policy: %+v", d)
	}
}

func TestFallsThroughToDefault(t *testing.T) {
	in := usbInput()
	in.Channel = Print // policy is USB-only

	if d := Evaluate(bundle(aadhaarToUSB()), in); d.Verdict != Log || d.Matched {
		t.Errorf("verdict = %q matched = %v, want log and no match", d.Verdict, d.Matched)
	}
}

func TestConfidenceFloorIsEnforced(t *testing.T) {
	in := usbInput()
	in.Confidence["aadhaar"] = 0.6 // below the policy's 0.8

	if d := Evaluate(bundle(aadhaarToUSB()), in); d.Verdict != Log {
		t.Errorf("verdict = %q, want log — a low-confidence match must not block", d.Verdict)
	}
}

func TestDisabledPolicyIsSkipped(t *testing.T) {
	p := aadhaarToUSB()
	p.Enabled = false

	if d := Evaluate(bundle(p), usbInput()); d.Verdict != Log {
		t.Errorf("verdict = %q, want log for a disabled policy", d.Verdict)
	}
}

func TestFirstMatchWins(t *testing.T) {
	allowFirst := Policy{
		ID: "pol_allow", Version: 1, Enabled: true, Order: 10,
		Match:  Condition{Subject: &Subject{Groups: []string{"retail-ops"}}},
		Action: Action{Verdict: Allow},
	}

	d := Evaluate(bundle(aadhaarToUSB(), allowFirst), usbInput())
	if d.Verdict != Allow || d.PolicyID != "pol_allow" {
		t.Errorf("verdict = %q from %q, want allow from pol_allow (lower Order runs first)",
			d.Verdict, d.PolicyID)
	}
}

func TestExceptionSuppressesAndIsRecorded(t *testing.T) {
	p := aadhaarToUSB()
	expiry := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	p.Exceptions = []Exception{{
		Subject: Subject{Users: []string{"samiran@bank.example"}},
		Expires: &expiry, Ticket: "GRC-4471",
	}}

	d := Evaluate(bundle(p), usbInput())
	if d.Verdict != Log {
		t.Errorf("verdict = %q, want log — the exception should suppress the block", d.Verdict)
	}
	if d.ExceptionTicket != "GRC-4471" {
		t.Errorf("ExceptionTicket = %q, want GRC-4471 — suppressions must be auditable", d.ExceptionTicket)
	}
}

func TestExpiredExceptionDoesNotSuppress(t *testing.T) {
	p := aadhaarToUSB()
	expiry := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // before the input time
	p.Exceptions = []Exception{{
		Subject: Subject{Users: []string{"samiran@bank.example"}},
		Expires: &expiry, Ticket: "GRC-0001",
	}}

	if d := Evaluate(bundle(p), usbInput()); d.Verdict != Block {
		t.Errorf("verdict = %q, want block — the exception has expired", d.Verdict)
	}
}

func TestNotCondition(t *testing.T) {
	p := aadhaarToUSB()
	p.Match.All = append(p.Match.All, Condition{
		Not: &Condition{Subject: &Subject{Groups: []string{"kyc-operations"}}},
	})

	if d := Evaluate(bundle(p), usbInput()); d.Verdict != Block {
		t.Errorf("verdict = %q, want block for a user outside kyc-operations", d.Verdict)
	}

	in := usbInput()
	in.Groups = []string{"kyc-operations"}
	if d := Evaluate(bundle(p), in); d.Verdict != Block && d.Verdict != Log {
		t.Fatalf("unexpected verdict %q", d.Verdict)
	} else if d.Verdict == Block {
		t.Errorf("verdict = block, want log — kyc-operations is excluded by the NOT")
	}
}

func TestEmptyConditionMatchesNothing(t *testing.T) {
	p := Policy{ID: "pol_empty", Version: 1, Enabled: true, Action: Action{Verdict: Block}}

	if d := Evaluate(bundle(p), usbInput()); d.Verdict != Log {
		t.Errorf("verdict = %q, want log — an empty condition must never match everything", d.Verdict)
	}
}

func TestDomainMatch(t *testing.T) {
	cases := []struct {
		pattern, host string
		want          bool
	}{
		{"*.example.com", "upload.example.com", true},
		{"*.example.com", "example.com", true},
		{"*.example.com", "notexample.com", false},
		{"*.example.com", "example.com.evil.net", false},
		{"example.com", "example.com", true},
		{"example.com", "sub.example.com", false},
	}
	for _, c := range cases {
		if got := domainMatch(c.pattern, c.host); got != c.want {
			t.Errorf("domainMatch(%q, %q) = %v, want %v", c.pattern, c.host, got, c.want)
		}
	}
}
