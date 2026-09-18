package api_test

import (
	"net/http"
	"strings"
	"testing"
)

// testAgentURL is what the fixture's control plane tells endpoints to reach.
const testAgentURL = "https://dlp.test.example:8443"

// The console builds a ready-to-run install command, and it can only do that at
// the moment a token is created: the plaintext is returned once and stored only
// as a hash. So the address has to come back beside it.
//
// Before this, the Enrollment page printed the command with <url> and <token>
// literally in angle brackets, directly beneath the secret it was about to
// forget. The administrator copied a secret, copied a command, and pasted one
// into the other by hand.
//
// Worth a test at this layer because a mutation deleting the field from the
// response broke nothing: the console would quietly fall back to its placeholder
// for ever, and the page would look like a deployment that had not been
// configured rather than a server that had stopped answering.
func TestCreatingATokenReturnsWhereEndpointsShouldConnect(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", map[string]any{
		"label": "branch laptops", "max_uses": 5, "expires_in_days": 7,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d, body %s", rec.Code, rec.Body)
	}

	body := decode(t, rec.Body)
	got, _ := body["agent_url"].(string)
	if got != testAgentURL {
		t.Fatalf("agent_url = %q, want %q: the console cannot assemble an install "+
			"command without it, and falls back to a placeholder that looks like a "+
			"misconfigured deployment", got, testAgentURL)
	}

	// And the token itself, which is the other half of that command.
	if token, _ := body["token"].(string); !strings.HasPrefix(token, "dsdlp_ent_") {
		t.Errorf("token = %q", token)
	}
}
