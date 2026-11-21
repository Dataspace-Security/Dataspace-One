package api_test

import (
	"net/http"
	"strings"
	"testing"

	"github.com/dataspace-security/dssone/internal/enrolcode"
)

// testAgentURL is what the fixture's control plane tells endpoints to reach.
const testAgentURL = "https://dlp.test.example:8443"

// testInstallerURL is the origin the fixture's console serves the agent
// installer from.
const testInstallerURL = "https://console.test.example"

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

// A machine should need one string. The code carries the address with the token,
// so `install -token <code>` is the whole command and an administrator cannot
// paste a token into the wrong deployment's address.
func TestCreatingATokenReturnsOneCodeThatCarriesTheAddress(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", map[string]any{
		"label": "one string", "max_uses": 5, "expires_in_days": 7,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	code, _ := body["enrolment_code"].(string)
	addr, token, err := enrolcode.Decode(code)
	if err != nil {
		t.Fatalf("enrolment_code %q: %v", code, err)
	}
	if addr != testAgentURL {
		t.Errorf("code address = %q, want %q", addr, testAgentURL)
	}
	if want, _ := body["token"].(string); token != want {
		t.Errorf("code carries a different token than the response shows")
	}
}

// The seat count and the label are both typed by a person. A count past the
// column's range reached the database and came back as a 500; a label of
// spaces was stored as an invisible name, and one with no length limit pushed
// the rest of the token list off the page.
func TestCreatingATokenChecksWhatWasTyped(t *testing.T) {
	f := newFixture(t)

	for _, tc := range []struct {
		name string
		body map[string]any
		want int
	}{
		{"seat count past the column", map[string]any{"label": "x", "max_uses": 3000000000, "expires_in_days": 7}, http.StatusBadRequest},
		{"seat count past the ceiling", map[string]any{"label": "x", "max_uses": 1000001, "expires_in_days": 7}, http.StatusBadRequest},
		{"seat count at the ceiling", map[string]any{"label": "x", "max_uses": 1000000, "expires_in_days": 7}, http.StatusCreated},
		{"label past 80 characters", map[string]any{"label": strings.Repeat("a", 81), "max_uses": 5, "expires_in_days": 7}, http.StatusBadRequest},
		{"label of 80 characters", map[string]any{"label": strings.Repeat("a", 80), "max_uses": 5, "expires_in_days": 7}, http.StatusCreated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", tc.body)
			if rec.Code != tc.want {
				t.Fatalf("status %d, want %d: %s", rec.Code, tc.want, rec.Body)
			}
		})
	}

	rec := f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", map[string]any{
		"label": "   branch laptops  ", "max_uses": 5, "expires_in_days": 7,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d, body %s", rec.Code, rec.Body)
	}
	if got, _ := decode(t, rec.Body)["label"].(string); got != "branch laptops" {
		t.Errorf("label = %q, want it trimmed", got)
	}
}

// The one-line install is built from this origin, at the one moment the code
// exists. A response without it leaves the console showing only the commands
// that assume the agent is already on the machine.
func TestCreatingATokenReturnsWhereTheInstallerIs(t *testing.T) {
	f := newFixture(t)

	rec := f.postJSON(t, "/api/v1/enrollment-tokens", "token-a", map[string]any{
		"label": "one line", "max_uses": 5, "expires_in_days": 7,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d, body %s", rec.Code, rec.Body)
	}
	body := decode(t, rec.Body)
	if got, _ := body["installer_url"].(string); got != testInstallerURL {
		t.Errorf("installer_url = %q, want %q", got, testInstallerURL)
	}
	if code, _ := body["enrolment_code"].(string); code == "" {
		t.Error("no enrolment code beside the installer origin")
	}
}
