package api_test

// P1-1: an agent update rollout and its audit row must commit or roll back
// together.
//
// The console handlers move the rolling row and append its audit line in one
// tenant transaction (agentupdate.go), the way a policy publish does. The test
// revokes the app role's insert on audit_log so the audit write fails exactly
// where it used to be silently dropped, and proves the rollout row never lands
// with it.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/agentupdate"
	"github.com/dataspace-security/dssone/internal/server/api"
	"github.com/dataspace-security/dssone/internal/server/storetest"
)

// edSigner signs update descriptors under one test key, the way the bundle
// service does under the tenant's real key.
type edSigner struct{ priv ed25519.PrivateKey }

func (s edSigner) SignAgentUpdate(_ context.Context, _ uuid.UUID, payload []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, payload), nil
}

// agentRelease lays out one agent release the way agent-dist holds it:
// the binary, its sha in SHA256SUMS, and the version.
func agentRelease(t *testing.T, version string) *agentupdate.Catalog {
	t.Helper()
	dir := t.TempDir()
	name := "dssone-agent-linux-amd64"
	body := []byte("binary " + version)
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"),
		[]byte(hex.EncodeToString(sum[:])+"  "+name+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte(version+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return agentupdate.NewCatalog(dir)
}

func TestAgentUpdateStartIsAtomicWithItsAuditRow(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWithEnvOptions(t, func(env *storetest.Env, o *api.Options) {
		o.AgentUpdates = agentupdate.New(env.DB, agentRelease(t, "1.2.0"), edSigner{priv}, nil)
	})
	admin := f.env.AdminConn(t)

	rolloutCount := func() int {
		t.Helper()
		var n int
		if err := admin.QueryRow(t.Context(),
			`select count(*) from agent_update_rollouts where tenant_id = $1`,
			f.tenantA.ID).Scan(&n); err != nil {
			t.Fatalf("count rollouts: %v", err)
		}
		return n
	}
	auditCount := func() int {
		t.Helper()
		var n int
		if err := admin.QueryRow(t.Context(),
			`select count(*) from audit_log where tenant_id = $1 and action = 'agent_update.start'`,
			f.tenantA.ID).Scan(&n); err != nil {
			t.Fatalf("count audit: %v", err)
		}
		return n
	}
	start := func() int {
		t.Helper()
		rec := f.postJSON(t, "/api/v1/agent-update", "token-a", map[string]any{
			"version": "1.2.0",
		})
		return rec.Code
	}

	// 1. Refuse the audit insert: the rollout must not land either.
	if _, err := admin.Exec(t.Context(), `revoke insert on audit_log from dlp_app`); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if code := start(); code != 500 {
		t.Fatalf("start with the audit write refused = %d, want 500", code)
	}
	if n := rolloutCount(); n != 0 {
		t.Fatalf("a live rollout with no audit row: %d rows in agent_update_rollouts; "+
			"the start must roll back with its failed audit insert", n)
	}
	if n := auditCount(); n != 0 {
		t.Fatalf("%d audit rows for a start that did not commit", n)
	}
	if _, err := admin.Exec(t.Context(), `grant insert on audit_log to dlp_app`); err != nil {
		t.Fatalf("grant back: %v", err)
	}

	// 2. With the audit insert available, both land together.
	if code := start(); code != 201 {
		t.Fatalf("start with the audit write available = %d, want 201", code)
	}
	if n := rolloutCount(); n != 1 {
		t.Fatalf("agent_update_rollouts rows = %d, want 1", n)
	}
	if n := auditCount(); n != 1 {
		t.Fatalf("audit rows = %d, want 1", n)
	}
}
