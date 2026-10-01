package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// RedactContent only has synchronous rewrite machinery on the ai_prompt and
// browser_upload channels (internal/policy/model.go's own doc comment for
// the field explains why: answering with different content than was sent
// needs a synchronous caller, and internal/agent/browser.Server.Handle is
// the only one). Refusing a rule that sets it on a channel where it cannot
// fire is the same argument policy_approve_channel_test.go and
// policy_sanitize_channel_test.go already make for approve and
// sanitize_attachment, and all three checks share their tree-walk
// (conditionIsChannelSafe in policies.go).

func policyWithRedact(match map[string]any) map[string]any {
	return map[string]any{
		"name":     "a rule an administrator would reasonably write",
		"severity": "high",
		"enabled":  true,
		"document": map[string]any{
			"match":  match,
			"action": map[string]any{"verdict": "block", "redact_content": true},
		},
	}
}

func TestRedactContentIsRefusedOnChannelsItCannotHold(t *testing.T) {
	for name, match := range map[string]map[string]any{
		"usb":        {"channel": []string{"usb"}},
		"email":      {"channel": []string{"email"}},
		"cloud sync": {"channel": []string{"cloud_sync"}},
		"print":      {"channel": []string{"print"}},
		"no channel at all (matches every channel)": {"data": map[string]any{"detector": "aadhaar"}},
		"a safe channel or an unsafe one": {"any": []any{
			map[string]any{"channel": []string{"ai_prompt"}},
			map[string]any{"channel": []string{"usb"}},
		}},
		"negated safe channel matches everything else": {"not": map[string]any{
			"channel": []string{"ai_prompt"},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithRedact(match))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("create = %d, want 400: a redact_content rule that can fire on a "+
					"channel with no rewrite machinery was stored\n%s", rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), "ai_prompt") ||
				!strings.Contains(rec.Body.String(), "browser_upload") {
				t.Errorf("the refusal does not name both channels redact_content actually works on: %s", rec.Body)
			}
		})
	}
}

func TestRedactContentIsAcceptedWhenConfinedToASafeChannel(t *testing.T) {
	for name, match := range map[string]map[string]any{
		"ai prompt alone":      {"channel": []string{"ai_prompt"}},
		"browser upload alone": {"channel": []string{"browser_upload"}},
		"either safe channel":  {"channel": []string{"ai_prompt", "browser_upload"}},
		"both branches safe": {"any": []any{
			map[string]any{"channel": []string{"ai_prompt"}},
			map[string]any{"channel": []string{"browser_upload"}},
		}},
		"AND narrows an otherwise unrestricted data condition to a safe channel": {"all": []any{
			map[string]any{"channel": []string{"ai_prompt"}},
			map[string]any{"data": map[string]any{"detector": "aadhaar"}},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithRedact(match))
			if rec.Code != http.StatusCreated {
				t.Fatalf("create = %d, want 201: a redact_content rule confined to a channel "+
					"that can actually hold it was refused\n%s", rec.Code, rec.Body)
			}
		})
	}
}

// The check must be specific to redact_content. A policy that does not set
// it must be free to match any channel, the ordinary way to write a
// block/log/warn rule on usb, email, or anything else.
func TestChannelsUnsafeForRedactAreUnaffectedWhenItIsNotSet(t *testing.T) {
	f := newFixture(t)
	rec := f.postJSON(t, "/api/v1/policies", "token-a", map[string]any{
		"name":     "block aadhaar numbers over email",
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
