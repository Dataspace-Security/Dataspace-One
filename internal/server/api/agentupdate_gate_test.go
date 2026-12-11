package api_test

// v2 release model, plan item 10: an emergency-speed agent update start always
// waits for a second person, as an emergency policy publish does; a standard
// start goes straight through. The held start is a change approval (0643) and
// no update rolls until it is approved.

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/dataspace-security/dssone/internal/server/agentupdate"
	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

func TestAnEmergencyAgentUpdateStartWaitsForASecondPerson(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWithEnvOptions(t, func(env *storetest.Env, o *api.Options) {
		o.AgentUpdates = agentupdate.New(env.DB, agentRelease(t, "1.2.0"), edSigner{priv}, nil)
	})
	admin := f.env.AdminConn(t)
	count := func(q string) int {
		t.Helper()
		var n int
		if err := admin.QueryRow(t.Context(), q, f.tenantA.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	rollouts := func() int {
		return count(`select count(*) from agent_update_rollouts where tenant_id = $1`)
	}
	held := func() int {
		return count(`select count(*) from change_approvals where tenant_id = $1 and action = 'agentupdate.start' and status = 'pending'`)
	}

	rec := f.postJSON(t, "/api/v1/agent-update", "token-a", map[string]any{"version": "1.2.0", "speed": "emergency"})
	if rec.Code != 202 {
		t.Fatalf("an emergency start = %d, want 202 (held for a second person): %s", rec.Code, rec.Body)
	}
	if n := rollouts(); n != 0 {
		t.Fatalf("a held start must not roll: %d rollouts", n)
	}
	if n := held(); n != 1 {
		t.Fatalf("pending agentupdate.start approvals = %d, want 1", n)
	}

	rec = f.postJSON(t, "/api/v1/agent-update", "token-a", map[string]any{"version": "1.2.0"})
	if rec.Code != 201 {
		t.Fatalf("a standard start = %d, want 201: %s", rec.Code, rec.Body)
	}
	if n := rollouts(); n != 1 {
		t.Fatalf("rollouts = %d, want 1", n)
	}
}

// A release's history is the audit trail of its own object, oldest first, in
// the console's words.
func TestAFleetReleaseHistoryReadsBackItsAuditTrail(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWithEnvOptions(t, func(env *storetest.Env, o *api.Options) {
		o.AgentUpdates = agentupdate.New(env.DB, agentRelease(t, "1.2.0"), edSigner{priv}, nil)
	})
	rec := f.postJSON(t, "/api/v1/agent-update", "token-a", map[string]any{"version": "1.2.0"})
	if rec.Code != 201 {
		t.Fatalf("start = %d: %s", rec.Code, rec.Body)
	}
	var started struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &started); err != nil {
		t.Fatal(err)
	}
	if rec := f.postJSON(t, "/api/v1/fleet-releases/agent:"+started.ID+"/pause", "token-a",
		map[string]any{"reason": "disk alerts"}); rec.Code != 200 {
		t.Fatalf("pause through fleet-releases = %d: %s", rec.Code, rec.Body)
	}

	var got struct {
		History []struct {
			Label  string `json:"label"`
			Reason string `json:"reason"`
		} `json:"history"`
	}
	w := f.do(t, http.MethodGet, "/api/v1/fleet-releases/agent:"+started.ID+"/history", "token-a")
	if w.Code != 200 {
		t.Fatalf("history = %d: %s", w.Code, w.Body)
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.History) != 2 || got.History[0].Label != "Started" || got.History[1].Label != "Paused" ||
		got.History[1].Reason != "disk alerts" {
		t.Fatalf("history: %+v", got.History)
	}
}
