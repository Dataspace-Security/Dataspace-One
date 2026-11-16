package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// Selectors the evaluator compares on and no endpoint can answer.
//
// The evaluator has matched on subject groups, subject departments, device tags,
// application publishers and application signatures since it was written, and
// the decision loop filled none of the inputs behind them. Each rule compiled,
// was signed into a bundle, reached the fleet, and evaluated against an empty
// value forever. Nothing said so -- not the API, not the console, not the
// simulator, which replays the same empty inputs and so agrees.
//
// `application.signed` was the dangerous one rather than merely the dead one:
// because the input was a plain bool, every observation asserted "unsigned", so
// the ordinary rule "block unsigned applications" matched every application on
// the machine. See policy.Input.Signed.
//
// Refused at publish time on the same argument the validator already makes for
// an empty condition and for capture_evidence: full -- the difference between a
// feature that is not built and a setting that silently does something other
// than what it says.

func policyWith(match map[string]any) map[string]any {
	return map[string]any{
		"name":     "a rule an administrator would reasonably write",
		"severity": "high",
		"enabled":  true,
		"document": map[string]any{
			"match":  match,
			"action": map[string]any{"verdict": "block"},
		},
	}
}

func TestSelectorsNothingCanFeedAreRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		match map[string]any
		says  string
	}{
		"subject groups": {
			match: map[string]any{"subject": map[string]any{"groups": []string{"payments"}}},
			says:  "directory",
		},
		"subject departments": {
			match: map[string]any{"subject": map[string]any{"departments": []string{"retail"}}},
			says:  "directory",
		},
		"device tags": {
			match: map[string]any{"device": map[string]any{"tags": []string{"pilot"}}},
			says:  "device.tags",
		},
		"application publishers": {
			match: map[string]any{"application": map[string]any{"publishers": []string{"Acme Ltd"}}},
			says:  "publisher",
		},
		"block unsigned applications": {
			match: map[string]any{"application": map[string]any{"signed": false}},
			says:  "signature",
		},
		"require signed applications": {
			match: map[string]any{"application": map[string]any{"signed": true}},
			says:  "signature",
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWith(tc.match))

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("create = %d, want 400: the rule was stored and can never fire\n%s",
					rec.Code, rec.Body)
			}
			// The message has to name what is missing. "Unsupported" leaves the
			// author unable to tell whether to wait for a feature or to write the
			// rule a different way.
			if !strings.Contains(rec.Body.String(), tc.says) {
				t.Errorf("the refusal does not say why: %s", rec.Body)
			}
		})
	}
}

// Nested inside all/any/not too, or the check is one `"all": [...]` away from
// being decorative -- and that is how every non-trivial rule is written.
func TestAnUnfeedableSelectorIsRefusedInsideANestedCondition(t *testing.T) {
	for name, match := range map[string]map[string]any{
		"inside all": {"all": []any{
			map[string]any{"channel": []string{"usb"}},
			map[string]any{"subject": map[string]any{"groups": []string{"payments"}}},
		}},
		"inside any": {"any": []any{
			map[string]any{"channel": []string{"usb"}},
			map[string]any{"device": map[string]any{"tags": []string{"pilot"}}},
		}},
		"inside not": {"not": map[string]any{
			"application": map[string]any{"signed": false},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWith(match))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("create = %d, want 400\n%s", rec.Code, rec.Body)
			}
		})
	}
}

// The selectors that do work must keep working. A refusal that swept up
// subject.users or application.processes would take away the ordinary way to
// write these rules, which is worse than the gap it closes.
func TestTheSelectorsTheEndpointCanAnswerAreStillAccepted(t *testing.T) {
	for name, match := range map[string]map[string]any{
		"subject users":          {"subject": map[string]any{"users": []string{"priya@bank.example"}}},
		"device ids":             {"device": map[string]any{"ids": []string{"dev-1"}}},
		"device os":              {"device": map[string]any{"os": []string{"windows"}}},
		"application processes":  {"application": map[string]any{"processes": []string{"chrome.exe"}}},
		"destination kinds":      {"destination": map[string]any{"kinds": []string{"removable"}}},
		"destination usb vendor": {"destination": map[string]any{"usb_vids": []string{"0781"}}},
		"destination domains":    {"destination": map[string]any{"domains": []string{"*.example.com"}}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWith(match))
			if rec.Code != http.StatusCreated {
				t.Fatalf("create = %d, want 201: a working selector was refused\n%s",
					rec.Code, rec.Body)
			}
		})
	}
}

// The agent's file watcher reports the "file" channel, and a rule scoped to it
// is how a tenant finds sensitive data written to disk. It used to be refused
// as a channel no observation carries, which was true of "removable" but not
// of "file".
func TestAPolicyMayBeScopedToTheFileChannel(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a",
		policyWith(map[string]any{"channel": []string{"file"}}))
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("a policy scoped to the file channel = %d: %s", rec.Code, rec.Body)
	}

	// "removable" is still a spelling no observation carries.
	rec = f.postJSON(t, "/api/v1/policies", "token-a",
		policyWith(map[string]any{"channel": []string{"removable"}}))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("a policy scoped to removable = %d, want 400", rec.Code)
	}
}
