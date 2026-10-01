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
// This exercises the same three checks policy_approve_channel_test.go,
// policy_sanitize_channel_test.go and policy_redact_channel_test.go already
// cover for other unsafe channels, scoped to the one this session adds.

func TestApproveSanitizeAndRedactAreAllRefusedOnAIResponse(t *testing.T) {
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
}

// block/warn/log are exactly what this channel is for (docs/POLICY_MODEL.md
// section 9's recommendation), and content inspection runs in full on it --
// unlike fim, a data condition is not refused here. Neither check above
// should spill over onto verdicts or conditions it was never meant to touch.
func TestPlainVerdictsAreAcceptedOnAIResponse(t *testing.T) {
	for _, verdict := range []string{"allow", "log", "warn", "justify", "block", "quarantine", "encrypt"} {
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
