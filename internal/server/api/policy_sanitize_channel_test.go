package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// SanitizeAttachment only has synchronous rewrite machinery on the
// browser_upload channel (internal/policy/model.go's own doc comment for
// the field explains why: rewriting what leaves the endpoint needs a
// synchronous caller to hand the disarmed bytes back to, and a file already
// on disk has nowhere synchronous to send one). Refusing a rule that sets
// it on a channel where it cannot fire is the same argument
// policy_approve_channel_test.go already makes for approve, and the two
// checks share their tree-walk (conditionIsChannelSafe in policies.go).

func policyWithSanitize(match map[string]any) map[string]any {
	return map[string]any{
		"name":     "a rule an administrator would reasonably write",
		"severity": "high",
		"enabled":  true,
		"document": map[string]any{
			"match":  match,
			"action": map[string]any{"verdict": "block", "sanitize_attachment": true},
		},
	}
}

func TestSanitizeAttachmentIsRefusedOnChannelsItCannotHold(t *testing.T) {
	for name, match := range map[string]map[string]any{
		"usb":        {"channel": []string{"usb"}},
		"email":      {"channel": []string{"email"}},
		"cloud sync": {"channel": []string{"cloud_sync"}},
		"ai_prompt, which shares the synchronous machinery but never carries a file": {
			"channel": []string{"ai_prompt"},
		},
		"no channel at all (matches every channel)": {"data": map[string]any{"detector": "macros_present"}},
		"a safe channel or an unsafe one": {"any": []any{
			map[string]any{"channel": []string{"browser_upload"}},
			map[string]any{"channel": []string{"usb"}},
		}},
		"negated safe channel matches everything else": {"not": map[string]any{
			"channel": []string{"browser_upload"},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithSanitize(match))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("create = %d, want 400: a sanitize_attachment rule that can fire on a "+
					"channel with no rewrite machinery was stored\n%s", rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), "browser_upload") {
				t.Errorf("the refusal does not name the channel sanitize_attachment actually works on: %s", rec.Body)
			}
		})
	}
}

func TestSanitizeAttachmentIsAcceptedWhenConfinedToTheSafeChannel(t *testing.T) {
	for name, match := range map[string]map[string]any{
		"browser upload alone": {"channel": []string{"browser_upload"}},
		"AND narrows an otherwise unrestricted data condition to the safe channel": {"all": []any{
			map[string]any{"channel": []string{"browser_upload"}},
			map[string]any{"data": map[string]any{"detector": "macros_present"}},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithSanitize(match))
			if rec.Code != http.StatusCreated {
				t.Fatalf("create = %d, want 201: a sanitize_attachment rule confined to the channel "+
					"that can actually hold it was refused\n%s", rec.Code, rec.Body)
			}
		})
	}
}

// Handle() checks RedactedContent before SanitizedContent and returns on the
// first hit, so a policy setting both would silently answer with a
// text-masked copy that still carries whatever sanitize_attachment was meant
// to strip. Refusing the combination at publish time is the same argument
// conditionIsFeedable already makes for a selector no endpoint can answer.
func TestRedactContentAndSanitizeAttachmentCannotBothBeSet(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name":     "a rule an administrator would reasonably write",
		"severity": "high",
		"enabled":  true,
		"document": map[string]any{
			"match":  map[string]any{"channel": []string{"browser_upload"}},
			"action": map[string]any{"verdict": "block", "redact_content": true, "sanitize_attachment": true},
		},
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("create = %d, want 400: a rule combining redact_content and "+
			"sanitize_attachment was stored\n%s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "sanitize_attachment") {
		t.Errorf("the refusal does not name both fields: %s", rec.Body)
	}
}

// The check must be specific to sanitize_attachment. A policy that does not
// set it must be free to match any channel, the ordinary way to write a
// block/log/warn rule on usb, email, or anything else.
func TestChannelsUnsafeForSanitizeAreUnaffectedWhenItIsNotSet(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name":     "block macros over email without disarming them",
		"severity": "high",
		"enabled":  true,
		"document": map[string]any{
			"match":  map[string]any{"channel": []string{"email"}},
			"action": map[string]any{"verdict": "block"},
		},
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d, want 201: a plain block on email was refused\n%s", rec.Code, rec.Body)
	}
}
