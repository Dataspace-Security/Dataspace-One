package api_test

import (
	"net/http"
	"testing"
)

// ai_response (an AI assistant's reply, the direction opposite ai_prompt) is
// deliberately absent from approvalSafeChannels, sanitizeSafeChannels and
// redactSafeChannels in policies.go: by the time this channel's request
// reaches the agent the content it describes has already rendered on the
// user's screen, so there is no synchronous caller left to hand a masked
// copy, a disarmed file, or an approval decision back to. See
// docs/POLICY_MODEL.md section 9 and docs/features/03-ai-native-dlp.md.
//
// justify is refused there too, for a sharper reason than "no observable
// effect": internal/agent/shim.go's browserDecider defers recording a
// justify verdict until a second message answers it, and
// internal/agent/browser/server.go's KindResponse branch never asks for one
// (there is no user action left to hold behind a business-reason prompt --
// the reply already rendered), so the event is not merely unenforced, it is
// never recorded at all. Unlike the other three, this is a single-channel
// refusal (conditionCanReachChannel), not a short-safe-list one: justify
// still works, weakly but without losing anything, on every other channel
// (TestOtherVerdictsAreUnaffectedByTheApproveChannelCheck in
// policy_approve_channel_test.go already pins that down for usb), so the
// check must not spill over onto them the way reusing approvalSafeChannels
// here would.
//
// This exercises the same three checks policy_approve_channel_test.go,
// policy_sanitize_channel_test.go and policy_redact_channel_test.go already
// cover for other unsafe channels, scoped to the one this session adds, plus
// the new justify-specific one.

func TestApproveSanitizeRedactAndJustifyAreAllRefusedOnAIResponse(t *testing.T) {
	match := map[string]any{"channel": []string{"ai_response"}}

	t.Run("approve", func(t *testing.T) {
		f := newFixture(t)
		rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithVerdict(match, "approve"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("create = %d, want 400: an approve rule confined to ai_response was stored\n%s",
				rec.Code, rec.Body)
		}
	})

	t.Run("sanitize_attachment", func(t *testing.T) {
		f := newFixture(t)
		rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithSanitize(match))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("create = %d, want 400: a sanitize_attachment rule confined to ai_response was stored\n%s",
				rec.Code, rec.Body)
		}
	})

	t.Run("redact_content", func(t *testing.T) {
		f := newFixture(t)
		rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithRedact(match))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("create = %d, want 400: a redact_content rule confined to ai_response was stored\n%s",
				rec.Code, rec.Body)
		}
	})

	t.Run("justify", func(t *testing.T) {
		f := newFixture(t)
		rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithVerdict(match, "justify"))
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("create = %d, want 400: a justify rule confined to ai_response was stored -- "+
				"its event would be silently lost\n%s", rec.Code, rec.Body)
		}
	})
}

// justify is refused only on ai_response, never on any other channel --
// usb/email/etc. still accept it (weakly enforced, but recorded), so a
// condition that could reach ai_response through an all/any nesting must be
// refused the same way a bare channel:[ai_response] condition is.
func TestJustifyIsRefusedThroughNestedConditionsReachingAIResponse(t *testing.T) {
	for name, match := range map[string]map[string]any{
		"any branch is ai_response alone": {"any": []any{
			map[string]any{"channel": []string{"ai_response"}},
			map[string]any{"channel": []string{"usb"}},
		}},
		"all narrows to ai_response plus a data condition": {"all": []any{
			map[string]any{"channel": []string{"ai_response"}},
			map[string]any{"data": map[string]any{"detector": "aadhaar"}},
		}},
		"no channel at all (matches every channel, ai_response included)": {
			"data": map[string]any{"detector": "aadhaar"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithVerdict(match, "justify"))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("create = %d, want 400\n%s", rec.Code, rec.Body)
			}
		})
	}
}

// justify confined to a channel where the prompt can actually be shown is
// still exactly as it was: the ai_response refusal above is the only place
// it is refused.
func TestJustifyStillWorksOnPromptChannels(t *testing.T) {
	for name, match := range map[string]map[string]any{
		"ai_prompt alone":      {"channel": []string{"ai_prompt"}},
		"browser_upload alone": {"channel": []string{"browser_upload"}},
		"email alone":          {"channel": []string{"email"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithVerdict(match, "justify"))
			if rec.Code != http.StatusCreated {
				t.Fatalf("create = %d, want 201: justify confined to a prompt channel was refused\n%s",
					rec.Code, rec.Body)
			}
		})
	}
}

// And it is refused where no prompt can be shown: a justify that can reach
// a channel with nothing to ask (or, by OR, through one) is a rule the
// employee would never actually see a question from.
func TestJustifyIsRefusedOnChannelsThatCannotShowAPrompt(t *testing.T) {
	for name, match := range map[string]map[string]any{
		"usb alone":   {"channel": []string{"usb"}},
		"print alone": {"channel": []string{"print"}},
		"an OR branch is enough": {"any": []any{
			map[string]any{"channel": []string{"usb"}},
			map[string]any{"channel": []string{"email"}},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithVerdict(match, "justify"))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("create = %d, want 400: a justify that can reach %s was accepted\n%s",
					rec.Code, name, rec.Body)
			}
		})
	}
}

// A Not is never treated as excluding ai_response, even in the one shape
// that provably does ("not channel:[ai_response]" matches every other
// channel and nothing else) -- the same conservative stance
// conditionIsChannelSafe's own doc comment already takes for the opposite
// question, for the same reason: reasoning about the general case needs a
// full boolean expansion neither check attempts. Refusing a rule that was
// actually safe is the acceptable direction of being wrong here; silently
// losing an event is not.
func TestJustifyRefusesANegatedConditionEvenWhenProvablySafe(t *testing.T) {
	f := newFixture(t)
	match := map[string]any{"not": map[string]any{"channel": []string{"ai_response"}}}
	rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithVerdict(match, "justify"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("create = %d, want 400 (conservative refusal), got acceptance\n%s", rec.Code, rec.Body)
	}
}

// block/warn/log are exactly what this channel is for (docs/POLICY_MODEL.md
// section 9's recommendation), and content inspection runs in full on it --
// unlike fim, a data condition is not refused here. Neither check above
// should spill over onto verdicts or conditions it was never meant to touch.
func TestPlainVerdictsAreAcceptedOnAIResponse(t *testing.T) {
	for _, verdict := range []string{"allow", "log", "warn", "block", "quarantine"} {
		t.Run(verdict, func(t *testing.T) {
			f := newFixture(t)
			match := map[string]any{"all": []any{
				map[string]any{"channel": []string{"ai_response"}},
				map[string]any{"data": map[string]any{"detector": "aadhaar"}},
			}}
			rec := f.postJSON(t, "/api/v1/policies", "token-a", policyWithVerdict(match, verdict))
			if rec.Code != http.StatusCreated {
				t.Fatalf("create = %d, want 201: verdict %q on ai_response with a data condition was refused\n%s",
					rec.Code, verdict, rec.Body)
			}
		})
	}
}
