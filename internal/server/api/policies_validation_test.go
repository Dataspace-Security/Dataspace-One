package api

import (
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collector"
	"github.com/dataspace-security/dssone/internal/policy"
)

// validate is exercised directly rather than through the fixture, which
// needs Postgres: these are the publish-time refusals a rule with no
// database at all can prove or disprove.

func policyDocument(match policy.Condition, verdict policy.Verdict) policyRequest {
	if verdict == "" {
		verdict = policy.Block
	}
	return policyRequest{
		Name: "validation probe",
		Document: policy.PolicyDocument{
			Match:  match,
			Action: policy.Action{Verdict: verdict},
		},
	}
}

// H3: a node may say one thing. Condition.eval evaluates only the first of
// its set fields, so "USB AND file_copy" written as one node would ship
// as "any channel" without a word about the operation.
func TestAMultiSetFieldConditionIsRefused(t *testing.T) {
	cases := map[string]policy.Condition{
		"top level all and channel": {
			All:     []policy.Condition{{Channel: []policy.Channel{policy.USB}}},
			Channel: []policy.Channel{policy.USB},
		},
		"top level not and data": {
			Not:  &policy.Condition{Data: &policy.DataCondition{Detector: "aadhaar"}},
			Data: &policy.DataCondition{Detector: "aadhaar"},
		},
		"leaf channel and operation in one node": {
			Channel:   []policy.Channel{policy.USB},
			Operation: []string{"file_copy"},
		},
		"nested under all": {
			All: []policy.Condition{
				{Channel: []policy.Channel{policy.USB}},
				{Channel: []policy.Channel{policy.USB}, Operation: []string{"file_copy"}},
			},
		},
		"nested under not": {
			Not: &policy.Condition{
				Not:     &policy.Condition{},
				Subject: &policy.Subject{Users: []string{"priya"}},
			},
		},
	}
	for name, match := range cases {
		t.Run(name, func(t *testing.T) {
			err := policyDocument(match, policy.Block).validate()
			if err == nil {
				t.Fatalf("validate accepted a node with more than one set field")
			}
		})
	}

	// The form an editor writes for "USB AND file_copy" is two nodes under
	// all, and each node says one thing -- that must keep working.
	if err := policyDocument(policy.Condition{All: []policy.Condition{
		{Channel: []policy.Channel{policy.USB}},
		{Operation: []string{"file_copy"}},
	}}, policy.Block).validate(); err != nil {
		t.Fatalf("validate refused a single-field-per-node condition: %v", err)
	}
}

// H4: structurally set but semantically empty -- a sub-struct pointer with
// nothing in it is not the same as content, and {"not":{}} negates a
// condition that matches nothing, so it matches everything: a fleet-wide
// block.
func TestAnEmptySelectorIsRefused(t *testing.T) {
	cases := map[string]struct {
		match policy.Condition
		says  string
	}{
		"top level empty subject": {match: policy.Condition{Subject: &policy.Subject{}}, says: "subject"},
		"top level empty device":  {match: policy.Condition{Device: &policy.DeviceSel{}}, says: "device"},
		"top level empty data":    {match: policy.Condition{Data: &policy.DataCondition{}}, says: "data"},
		"top level empty not":     {match: policy.Condition{Not: &policy.Condition{}}, says: "everything"},
		"nested empty destination": {match: policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.USB}},
			{Destination: &policy.DestinationSel{}},
		}}, says: "destination"},
		"negated empty condition": {match: policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.USB}},
			{Not: &policy.Condition{Subject: &policy.Subject{}}},
		}}, says: "negating"},
		"nested empty data leaf": {match: policy.Condition{All: []policy.Condition{
			{Channel: []policy.Channel{policy.USB}},
			{Data: &policy.DataCondition{}},
		}}, says: "data"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			err := policyDocument(tc.match, policy.Block).validate()
			if err == nil {
				t.Fatalf("validate accepted a semantically empty condition")
			}
			if !strings.Contains(strings.ToLower(err.Error()), tc.says) {
				t.Errorf("the refusal should say what is empty and what to do about it:\n got:  %v", err)
			}
		})
	}

	// A pointer present with content is, as it has always been, fine.
	if err := policyDocument(policy.Condition{
		Not: &policy.Condition{Subject: &policy.Subject{Users: []string{"priya"}}},
	}, policy.Block).validate(); err != nil {
		t.Fatalf("validate refused a not with content: %v", err)
	}
}

// M2: Operation is matched case-insensitively against collector.Op* and
// nothing else, so a typo like "copy" for "file_copy" silently never fires.
func TestAnUnknownOperationIsRefused(t *testing.T) {
	cases := map[string]policy.Condition{
		"top level typo":     {Operation: []string{"copy"}},
		"nested under all":   {All: []policy.Condition{{Operation: []string{"moved"}}}},
		"nested under not":   {Not: &policy.Condition{Operation: []string{"copy_out"}}},
		"one valid one typo": {Operation: []string{"read", "delete"}}, // controls
	}
	for name, match := range cases {
		t.Run(name, func(t *testing.T) {
			err := policyDocument(match, policy.Block).validate()
			if name == "one valid one typo" {
				if err != nil {
					t.Fatalf("valid operations were refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("validate accepted an operation no collector reports")
			}
			if !strings.Contains(err.Error(), "file_copy") {
				t.Errorf("the refusal should list the operations the collector reports:\n got: %v", err)
			}
		})
	}

	// Every operation the collector reports must be accepted, and since the
	// match is case-insensitive, so must its uppercase spelling.
	for _, op := range []string{
		collector.OpCreate, collector.OpModify, collector.OpCopy, collector.OpRename,
		collector.OpDelete, collector.OpRead, collector.OpWrite, collector.OpCopyOut,
		collector.OpPrint, collector.OpMount, collector.OpUpload, collector.OpPrompt,
		collector.OpPasteOut, collector.OpResponse,
		collector.OpIntegrityChanged, collector.OpIntegrityDeleted,
	} {
		if err := policyDocument(policy.Condition{Operation: []string{op}}, policy.Block).validate(); err != nil {
			t.Errorf("validate refused the collector's own %q: %v", op, err)
		}
	}
}

// An agent that predates "before" reads it as matching nothing. Refused
// where that fails open -- a restricting rule that needs it to hold, an
// allow that needs it not to -- and accepted where it only makes an allow
// exempt less or a restricting rule stop more.
func TestABeforeThatFailsOpenOnAnOlderAgentIsRefused(t *testing.T) {
	at := time.Date(2026, 11, 27, 18, 0, 0, 0, time.UTC)
	usb := policy.Condition{Channel: []policy.Channel{policy.USB}}
	before := policy.Condition{Before: &at}
	whileBefore := policy.Condition{All: []policy.Condition{usb, before}}
	unlessBefore := policy.Condition{All: []policy.Condition{usb, {Not: &before}}}
	doubleNot := policy.Condition{All: []policy.Condition{usb, {Not: &policy.Condition{Not: &before}}}}
	for _, c := range []struct {
		name    string
		match   policy.Condition
		verdict policy.Verdict
		refused bool
	}{
		{"block while before", whileBefore, policy.Block, true},
		{"warn while before", whileBefore, policy.Warn, true},
		{"log while before", whileBefore, policy.Log, true},
		{"block under two nots", doubleNot, policy.Block, true},
		{"block unless before", unlessBefore, policy.Block, false},
		{"allow while before", whileBefore, policy.Allow, false},
		{"allow unless before", unlessBefore, policy.Allow, true},
		{"allow under two nots", doubleNot, policy.Allow, false},
	} {
		err := policyDocument(c.match, c.verdict).validate()
		if c.refused && (err == nil || !strings.Contains(err.Error(), "before")) {
			t.Errorf("%s: %v, want a refusal naming before", c.name, err)
		}
		if !c.refused && err != nil {
			t.Errorf("%s: %v, want accepted", c.name, err)
		}
	}
}
