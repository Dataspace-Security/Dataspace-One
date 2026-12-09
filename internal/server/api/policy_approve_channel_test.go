package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// policy.Verdict.Blocks() has never included Approve, so a policy setting
// approve on any channel other than browser_upload/ai_prompt compiled and
// published fine but silently resolved to allow at enforcement time -- the
// kernel shim's own enforcement check never matched it. See
// docs/features/04-policy-enforcement.md's "approve verdict, scoped to the
// browser/AI-prompt channel" entry, which named this exact gap and left it
// open on purpose pending this check: refusing it at publish time, the same
// argument conditionIsFeedable already makes for a selector no endpoint can
// answer.
//
// This does not attempt the larger fail-open-vs-fail-closed enforcement
// decision the docs call out separately -- it only stops an author from
// storing a rule whose verdict silently does something other than what it
// says.

func policyWithVerdict(match map[string]any, verdict string) map[string]any {
	return map[string]any{
		"name":     "a rule an administrator would reasonably write",
		"severity": "high",
		"enabled":  true,
		"document": map[string]any{
			"match":  match,
			"action": map[string]any{"verdict": verdict},
		},
	}
}

func TestApproveVerdictIsRefusedOnChannelsItCannotHold(t *testing.T) {
	for name, match := range map[string]map[string]any{
		"usb":        {"channel": []string{"usb"}},
		"email":      {"channel": []string{"email"}},
		"cloud sync": {"channel": []string{"cloud_sync"}},
		"no channel at all (matches every channel)": {"data": map[string]any{"label": "RESTRICTED"}},
		"a safe channel or an unsafe one": {"any": []any{
			map[string]any{"channel": []string{"browser_upload"}},
			map[string]any{"channel": []string{"usb"}},
		}},
		"a safe channel or anything else at all": {"any": []any{
			map[string]any{"channel": []string{"ai_prompt"}},
			map[string]any{"data": map[string]any{"label": "RESTRICTED"}},
		}},
		"negated safe channel matches everything else": {"not": map[string]any{
			"channel": []string{"browser_upload"},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithVerdict(match, "approve"))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("create = %d, want 400: an approve rule that can fire on a channel "+
					"with no approval machinery was stored\n%s", rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Body.String(), "browser_upload") {
				t.Errorf("the refusal does not name the channels approve actually works on: %s", rec.Body)
			}
		})
	}
}

func TestApproveVerdictIsAcceptedWhenConfinedToASafeChannel(t *testing.T) {
	for name, match := range map[string]map[string]any{
		"browser upload alone":     {"channel": []string{"browser_upload"}},
		"ai prompt alone":          {"channel": []string{"ai_prompt"}},
		"print, held in the queue": {"channel": []string{"print"}},
		"either safe channel":      {"channel": []string{"browser_upload", "ai_prompt"}},
		"both branches safe": {"any": []any{
			map[string]any{"channel": []string{"browser_upload"}},
			map[string]any{"channel": []string{"ai_prompt"}},
		}},
		"AND narrows an otherwise unrestricted data condition to a safe channel": {"all": []any{
			map[string]any{"channel": []string{"browser_upload"}},
			map[string]any{"data": map[string]any{"label": "RESTRICTED"}},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithVerdict(match, "approve"))
			if rec.Code != http.StatusCreated {
				t.Fatalf("create = %d, want 201: an approve rule confined to a channel that "+
					"can actually hold it was refused\n%s", rec.Code, rec.Body)
			}
		})
	}
}

// The check must be specific to approve. The verdicts with real behaviour on
// every channel (allow, log, block, quarantine) take no channel-scoping, and
// warn/justify now have their own narrower check: they may only reach a
// channel where the prompt can be shown.
func TestOtherVerdictsAreUnaffectedByTheApproveChannelCheck(t *testing.T) {
	for _, verdict := range []string{"allow", "log", "block", "quarantine"} {
		t.Run(verdict+" on usb", func(t *testing.T) {
			f := newFixture(t)
			match := map[string]any{"channel": []string{"usb"}}
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithVerdict(match, verdict))
			if rec.Code != http.StatusCreated {
				t.Fatalf("create = %d, want 201: verdict %q on usb was refused\n%s",
					rec.Code, verdict, rec.Body)
			}
		})
	}
	// The prompt verdicts are refused where nothing can be shown, accepted
	// where something can.
	for _, verdict := range []string{"warn", "justify"} {
		f := newFixture(t)
		match := map[string]any{"channel": []string{"usb"}}
		if rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithVerdict(match, verdict)); rec.Code != http.StatusBadRequest {
			t.Fatalf("%s on usb = %d, want 400 (nothing can show it)\n%s", verdict, rec.Code, rec.Body)
		}
		match = map[string]any{"channel": []string{"browser_upload"}}
		if rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithVerdict(match, verdict)); rec.Code != http.StatusCreated {
			t.Fatalf("%s confined to browser_upload = %d, want 201\n%s", verdict, rec.Code, rec.Body)
		}
	}
}
