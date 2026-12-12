package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/release"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"log/slog"
)

func TestChartDataForPolicyRollout(t *testing.T) {
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "chart-tenant")

	// Create a policy rollout directly in the database.
	var rolloutID uuid.UUID
	err := env.DB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		// The bundle's signing key is a row of its own (a uuid the tenant owns).
		keyID := uuid.New()
		if _, err := tx.Exec(ctx, `
			insert into tenant_signing_keys (id, tenant_id, public_key, private_key)
			values ($1,$2,'\x01','\x02')`, keyID, tenant.ID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `
			insert into policy_bundles (id, tenant_id, version, payload, signature, signing_key_id, device_group_id, policy_count, compiled_at)
			values ($1,$2,1,'payload','sig',$3,null,1,now())
			returning id`, uuid.New(), tenant.ID, keyID).Scan(&rolloutID)
	})
	if err != nil {
		t.Fatalf("insert bundle: %v", err)
	}
	rolloutID2 := rolloutID
	err = env.DB.InTenant(ctx, tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			insert into policy_rollouts (id, tenant_id, bundle_id, ring, status, auto_promote, speed, started_at, ring_entered_at)
			values ($1,$2,$3,0,'complete',true,'standard',now(),now())
			returning id`, rolloutID2, tenant.ID, rolloutID2).Scan(&rolloutID2)
	})
	if err != nil {
		t.Fatalf("insert rollout: %v", err)
	}

	detail, _ := json.Marshal(map[string]any{"from_ring": 0, "to_ring": 1})
	_ = store.WithAuditContext(ctx, store.AuditContext{})
	_, _ = env.DB.AppendAudit(ctx, store.AuditEntry{
		TenantID: tenant.ID, Action: "rollout.promote", TargetType: "rollout", TargetID: rolloutID2.String(),
		Detail:     json.RawMessage(detail),
		ActorEmail: "admin@example.com",
	})

	// The canary ring had no devices, so the promoter skipped it: ring 1 is
	// passed straight through to ring 2.
	skip, _ := json.Marshal(map[string]any{"ring": 1, "to_ring": 2, "reason": "no devices"})
	_, _ = env.DB.AppendAudit(ctx, store.AuditEntry{
		TenantID: tenant.ID, Action: "rollout.ring_skipped", TargetType: "rollout", TargetID: rolloutID2.String(),
		Detail: json.RawMessage(skip), ActorEmail: "system:promoter", OccurredAt: time.Now().Add(time.Second),
	})

	s := &Server{db: env.DB, log: slog.New(slog.DiscardHandler)}

	rel := release.Release{Type: release.TypePolicy, ID: rolloutID2.String(), Ring: 2, Status: release.StatusRolling, StartedAt: time.Now()}
	chart := s.chartDataFor(ctx, tenant.ID, rel)
	if len(chart) != 5 {
		t.Fatalf("chartDataFor returned %d rows, want 5", len(chart))
	}
	if chart[0].EnteredAt == nil || *chart[0].EnteredAt == "" {
		t.Error("ring 0 entered_at should be set")
	}
	if chart[1].EnteredAt == nil || *chart[1].EnteredAt == "" {
		t.Error("ring 1 entered_at should be set")
	}
	if chart[0].LeftAt == nil {
		t.Error("ring 0 left_at should be set by the promote")
	}
	if chart[1].LeftAt == nil {
		t.Error("the skipped ring 1 should have a left_at")
	}
	if chart[2].EnteredAt == nil {
		t.Error("ring 2 should be entered when ring 1 is skipped")
	}
}

func TestFilterFleetReleases(t *testing.T) {
	now := time.Now()
	in := []release.Release{
		{ID: "1", Type: release.TypePolicy, Status: release.StatusRolling, StartedAt: now},
		{ID: "2", Type: release.TypeAgent, Status: release.StatusPaused, StartedAt: now},
		{ID: "3", Type: release.TypePatch, Status: release.StatusComplete, StartedAt: now},
	}
	ids := func(rs []release.Release) string {
		s := ""
		for _, r := range rs {
			s += r.ID
		}
		return s
	}
	cases := []struct{ query, want string }{
		{"", "123"},
		{"type=agent", "2"},
		{"type=policy,patch", "13"},
		{"status=paused,complete", "23"},
		{"active=1", "12"},
		{"type=patch&active=1", ""},
	}
	for _, c := range cases {
		q, _ := url.ParseQuery(c.query)
		if got := ids(filterFleetReleases(in, q)); got != c.want {
			t.Errorf("%q = %q, want %q", c.query, got, c.want)
		}
	}
}

func TestFleetReleaseIDNeverClashesAcrossTypes(t *testing.T) {
	a := release.Release{Type: release.TypePolicy, ID: "x"}
	b := release.Release{Type: release.TypeAgent, ID: "x"}
	if fleetReleaseID(a) == fleetReleaseID(b) {
		t.Error("ids of different types must differ")
	}
}

func TestSplitFleetReleaseID(t *testing.T) {
	typ, id, ok := splitFleetReleaseID("patch:DEP-7")
	if !ok || typ != release.TypePatch || id != "DEP-7" {
		t.Errorf("got %q %q %v", typ, id, ok)
	}
	// An engine id may itself contain a colon; only the first splits.
	if _, id, ok := splitFleetReleaseID("agent:a:b"); !ok || id != "a:b" {
		t.Errorf("got %q %v", id, ok)
	}
	for _, bad := range []string{"", "policy", "policy:", "nope:1", ":1"} {
		if _, _, ok := splitFleetReleaseID(bad); ok {
			t.Errorf("%q should not parse", bad)
		}
	}
}

func TestFleetReleaseActionRefusals(t *testing.T) {
	s := &Server{}
	call := func(id, action string) int {
		r := httptest.NewRequest(http.MethodPost, "/", nil)
		r.SetPathValue("id", id)
		r.SetPathValue("action", action)
		w := httptest.NewRecorder()
		s.handleFleetReleaseAction(w, r)
		return w.Code
	}
	if got := call("bogus", "pause"); got != http.StatusNotFound {
		t.Errorf("a malformed id is 404, got %d", got)
	}
	if got := call("policy:1", "explode"); got != http.StatusBadRequest {
		t.Errorf("an unknown action is 400, got %d", got)
	}
	if got := call("patch:DEP-1", "rollback"); got != http.StatusConflict {
		t.Errorf("a patch has no release rollback: want 409, got %d", got)
	}
	for _, a := range []string{"promote-all", "halt"} {
		if got := call("patch:DEP-1", a); got != http.StatusConflict {
			t.Errorf("a patch has no %s: want 409, got %d", a, got)
		}
	}
}
