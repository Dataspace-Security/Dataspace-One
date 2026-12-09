package agentapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/agentversion"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// An agent below the minimum supported version is told so on every
// heartbeat; one at or above it is not.
func TestHeartbeatTellsAnUnsupportedAgentToUpdate(t *testing.T) {
	f := newFixture(t)
	cert, _ := f.enroll(t, f.newToken(t, 1), "MACHINE-1")
	client := f.client(cert)

	required := func(version string) *protocol.UpdateRequired {
		t.Helper()
		resp, body := f.post(t, client, "/api/agent/v1/heartbeat", protocol.Heartbeat{AgentVersion: version})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, body %s", resp.StatusCode, body)
		}
		var out struct {
			UpdateRequired *protocol.UpdateRequired `json:"update_required"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out.UpdateRequired
	}

	if r := required("1.0.0"); r != nil {
		t.Fatalf("no minimum set, yet told to update: %+v", r)
	}

	// The platform's floor.
	if err := agentversion.SetPlatformMinimum("1.1.0"); err != nil {
		t.Fatal(err)
	}
	defer agentversion.SetPlatformMinimum("")
	if r := required("1.0.0"); r == nil || r.MinimumVersion != "1.1.0" || r.RunningVersion != "1.0.0" {
		t.Fatalf("below the platform minimum: %+v", r)
	}
	if r := required("1.1.0"); r != nil {
		t.Fatalf("at the minimum, told to update: %+v", r)
	}

	// The tenant's own, newer one. The server caches it for a minute, so a
	// fresh fixture's first read is the one that counts.
	_ = agentversion.SetPlatformMinimum("")
	g := newFixture(t)
	gcert, _ := g.enroll(t, g.newToken(t, 1), "MACHINE-2")
	if err := g.env.DB.SetMinAgentVersion(context.Background(), g.tenant.ID, "2.0.0", nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	resp, body := g.post(t, g.client(gcert), "/api/agent/v1/heartbeat", protocol.Heartbeat{AgentVersion: "1.9.9"})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body %s", resp.StatusCode, body)
	}
	var out struct {
		UpdateRequired *protocol.UpdateRequired `json:"update_required"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.UpdateRequired == nil || out.UpdateRequired.MinimumVersion != "2.0.0" {
		t.Fatalf("below the tenant minimum: %+v %v", out.UpdateRequired, err)
	}
}
