package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Dynamic device groups (0571): a rule places devices, a device placed in
// a static group by hand stays there, priority decides between two rules,
// the preview counts without saving, and the membership is the same
// device_group_id every other feature reads (here: the patch ring groups).
func TestDynamicDeviceGroups(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	enroll := func(machine, host, os, osVersion string) uuid.UUID {
		d, err := f.env.DB.EnrollDevice(ctx, store.Device{TenantID: f.tenantA.ID, MachineID: machine, Hostname: host, OS: os, OSVersion: osVersion})
		if err != nil {
			t.Fatal(err)
		}
		return d.ID
	}
	lin1 := enroll("M1", "web-1", "linux", "22.04")
	lin2 := enroll("M2", "web-2", "linux", "24.04")
	win := enroll("M3", "fin-1", "windows", "10.0.19045")
	pinned := enroll("M4", "lab-1", "linux", "24.04")

	static := createGroup(t, f, "token-a", "lab")
	if _, err := f.env.DB.SetDeviceGroup(ctx, f.tenantA.ID, pinned, ptr(uuid.MustParse(static["ID"].(string)))); err != nil {
		t.Fatal(err)
	}
	// A patch endpoint row for lin1, to see the ring groups follow.
	if err := f.env.DB.InTenant(ctx, f.tenantA.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch, groups,
			site, last_seen, agent_version, enrolled_at, secret_hash) values ($1, $2, $3, 'web-1', 'linux', '22.04', 0, 'amd64', '[]',
			'', '', '', '', $4)`, uuid.New(), f.tenantA.ID, lin1.String(), "device:"+lin1.String())
		return err
	}); err != nil {
		t.Fatal(err)
	}

	linuxRule := map[string]any{"match": "all", "conditions": []map[string]any{{"field": "os", "op": "eq", "value": "linux"}}}
	// Preview: three linux devices match, one of them is pinned.
	rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-groups/preview", "token-a", map[string]any{"rule": linuxRule})
	if rec.Code != http.StatusOK {
		t.Fatalf("preview = %d %s", rec.Code, rec.Body)
	}
	if p := decode(t, rec.Body); p["matching"] != float64(3) || p["pinned"] != float64(1) {
		t.Fatalf("preview = %v", p)
	}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-groups/preview", "token-a-analyst", map[string]any{"rule": linuxRule}); rec.Code != http.StatusForbidden {
		t.Fatalf("analyst preview = %d", rec.Code)
	}
	for _, bad := range []map[string]any{
		{"name": "x", "kind": "dynamic"},
		{"name": "x", "kind": "dynamic", "rule": map[string]any{"conditions": []map[string]any{{"field": "shoe", "op": "eq", "value": "1"}}}},
		{"name": "x", "kind": "fuzzy"},
	} {
		if rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-groups", "token-a", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("%v = %d", bad, rec.Code)
		}
	}

	rec = f.sendJSON(t, http.MethodPost, "/api/v1/device-groups", "token-a",
		map[string]any{"name": "linux servers", "kind": "dynamic", "rule": linuxRule, "priority": 50})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	linuxGroup := uuid.MustParse(decode(t, rec.Body)["ID"].(string))
	groupOf := func(id uuid.UUID) *uuid.UUID {
		g, err := f.env.DB.DeviceGroupOf(ctx, f.tenantA.ID, id)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	if g := groupOf(lin1); g == nil || *g != linuxGroup {
		t.Fatalf("lin1 not placed: %v", g)
	}
	if g := groupOf(lin2); g == nil || *g != linuxGroup {
		t.Fatalf("lin2 not placed: %v", g)
	}
	if g := groupOf(win); g != nil {
		t.Fatalf("windows placed: %v", g)
	}
	if g := groupOf(pinned); g == nil || g.String() != static["ID"] {
		t.Fatal("a device placed by hand was moved by a rule")
	}
	var ringGroups string
	_ = f.env.DB.InTenant(ctx, f.tenantA.ID, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select groups from patch_endpoints where endpoint_id = $1`, lin1.String()).Scan(&ringGroups)
	})
	if ringGroups != `["linux servers"]` {
		t.Fatalf("patch ring groups = %s", ringGroups)
	}

	// A higher-priority rule takes the newer Ubuntu machine.
	rec = f.sendJSON(t, http.MethodPost, "/api/v1/device-groups", "token-a", map[string]any{"name": "noble", "kind": "dynamic", "priority": 10,
		"rule": map[string]any{"conditions": []map[string]any{{"field": "os_version", "op": "prefix", "value": "24."}}}})
	noble := uuid.MustParse(decode(t, rec.Body)["ID"].(string))
	if g := groupOf(lin2); g == nil || *g != noble {
		t.Fatalf("priority not honoured: %v", g)
	}

	// A device cannot be moved into a dynamic group by hand.
	if _, err := f.env.DB.SetDeviceGroup(ctx, f.tenantA.ID, win, &linuxGroup); err != store.ErrGroupIsDynamic {
		t.Fatalf("manual move into a dynamic group = %v", err)
	}

	// Changing the rule re-evaluates at once: windows only now.
	rec = f.sendJSON(t, http.MethodPut, "/api/v1/device-groups/"+linuxGroup.String()+"/rule", "token-a",
		map[string]any{"rule": map[string]any{"conditions": []map[string]any{{"field": "os", "op": "eq", "value": "windows"}}}})
	if rec.Code != http.StatusOK {
		t.Fatalf("update = %d %s", rec.Code, rec.Body)
	}
	if g := groupOf(win); g == nil || *g != linuxGroup {
		t.Fatalf("windows not placed after the rule change: %v", g)
	}
	if g := groupOf(lin1); g != nil {
		t.Fatalf("lin1 still in the group: %v", g)
	}
	if rec := f.sendJSON(t, http.MethodPut, "/api/v1/device-groups/"+static["ID"].(string)+"/rule", "token-a",
		map[string]any{"rule": linuxRule}); rec.Code != http.StatusConflict {
		t.Fatalf("rule on a static group = %d", rec.Code)
	}

	// The list shows kind, rule and member count.
	rec = f.sendJSON(t, http.MethodGet, "/api/v1/device-groups", "token-a", nil)
	body := rec.Body.String()
	if !strings.Contains(body, `"kind":"dynamic"`) || !strings.Contains(body, `"member_count":1`) {
		t.Fatalf("list = %s", body)
	}
	if rec := f.sendJSON(t, http.MethodGet, "/api/v1/device-groups/fields", "token-a", nil); !strings.Contains(rec.Body.String(), "os_version") {
		t.Fatalf("fields = %s", rec.Body)
	}

	// The periodic pass: a device that stops reporting leaves a "seen in
	// the last day" group.
	recent := map[string]any{"conditions": []map[string]any{{"field": "last_seen_days", "op": "lt", "value": "1"}}}
	if rec := f.sendJSON(t, http.MethodPost, "/api/v1/device-groups", "token-a", map[string]any{"name": "recent", "kind": "dynamic", "priority": 5, "rule": recent}); rec.Code != http.StatusCreated {
		t.Fatal(rec.Body)
	}
	if moves, err := f.env.DB.EvaluateDynamicGroups(ctx, f.tenantA.ID, nil, time.Now().UTC()); err != nil || len(moves) != 0 {
		t.Fatalf("never-seen devices moved: %v %v", moves, err)
	}
	// Tenant B's sweep sees none of tenant A's groups.
	if moves, err := f.env.DB.EvaluateDynamicGroups(ctx, f.tenantB.ID, nil, time.Now().UTC()); err != nil || len(moves) != 0 {
		t.Fatalf("tenant B moved %v %v", moves, err)
	}
	if len(f.auditActions(t, f.tenantA.ID, "device_group.rule_update")) != 1 {
		t.Error("rule change not audited")
	}
}

func ptr[T any](v T) *T { return &v }
