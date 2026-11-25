package api_test

import (
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/api"
)

// The add-devices pages used to offer download commands and installer files on
// every deployment, including the production one that started without the
// agent distribution settings and cannot serve a single byte of agent. A broken
// download there is not a misconfiguration the user can fix, so the console
// says what the flag means. It is a fact about the deployment, not the
// tenant, and it is reported where the deployment's other facts are -- the
// sign-in endpoint -- so the pages that need it are already reading it.
//
// The fixture serves an installer origin by default, which is the half that
// must stay true; clearing it reports the half that must not be read as true
// any longer.
func TestAuthMethodsReportsAgentDistribution(t *testing.T) {
	f := newFixture(t)
	methods := decode(t, f.do(t, http.MethodGet, "/api/v1/auth/methods", "").Body)
	if methods["agent_distribution_enabled"] != true {
		t.Fatalf("agent_distribution_enabled = %v, want true: the fixture's "+
			"console serves the agent installer from %s",
			methods["agent_distribution_enabled"], testInstallerURL)
	}

	// No installer origin: the deployment does not host the agent, and the
	// answer must say so rather than let the console keep offering downloads.
	f2 := newFixtureWithOptions(t, func(o *api.Options) {
		o.InstallerURL = ""
		o.ExtensionUpdateURL = ""
	})
	methods = decode(t, f2.do(t, http.MethodGet, "/api/v1/auth/methods", "").Body)
	if got, _ := methods["agent_distribution_enabled"].(bool); got {
		t.Error("agent_distribution_enabled = true on a deployment that hosts no agent")
	}
}
