package patch

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestNextOpenUsesTheWindowCalendar(t *testing.T) {
	// Wednesday 10:00 UTC. A daily 02:00-04:00 window next opens Thursday 02:00.
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	mw := MaintenanceWindow{
		ID: uuid.New(), Days: []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"},
		WindowStart: "02:00", WindowEnd: "04:00", Timezone: "UTC",
	}
	at, open, ok := mw.NextOpen(now)
	if !ok || open || !at.Equal(time.Date(2026, 12, 3, 2, 0, 0, 0, time.UTC)) {
		t.Fatalf("next = %v open=%v ok=%v", at, open, ok)
	}
	inside := time.Date(2026, 12, 2, 3, 0, 0, 0, time.UTC)
	at, open, ok = mw.NextOpen(inside)
	if !ok || !open || !at.Equal(time.Date(2026, 12, 2, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("close = %v open=%v ok=%v", at, open, ok)
	}
	mw.Timezone = "Not/AZone"
	if mw.InWindow(now) {
		t.Fatal("an unknown timezone was treated as inside the window")
	}
	if holdOutsideWindow(mw, now, true) {
		t.Fatal("an emergency install was held for the window")
	}
	mw.Timezone = "UTC"
	if !holdOutsideWindow(mw, now, false) {
		t.Fatal("a non-emergency install was allowed outside the window")
	}
}

func TestInstallOutsideTheWindowNeedsAnEmergency(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	f.setState(t, StateStaged)
	ctx := context.Background()
	today := strings.ToLower(time.Now().UTC().Weekday().String()[:3])
	other := "mon"
	if today == "mon" {
		other = "tue"
	}
	sql := f.exec
	sql(t, `
		insert into patch_maintenance_windows
			(id, tenant_id, name, days, window_start, window_end, timezone, created_by)
		values ($1, $2, 'night', $3::jsonb, '02:00', '04:00', 'UTC', 'ada')`,
		uuid.New(), f.tenant, `["`+other+`"]`)

	if _, err := f.s.TriggerInstall(ctx, f.tenant, "user:ada@acme", f.depID, TriggerScope{All: true}, "now"); !errors.Is(err, ErrConflict) {
		t.Fatalf("install outside the window = %v, want ErrConflict", err)
	}
	if c := f.count(t, `select count(*) from device_commands where kind = 'install_staged'`); c != 0 {
		t.Fatalf("%d installs started outside the window", c)
	}

	sql(t, `update patch_deployments set emergency = true where deployment_id = $1`, f.depID)
	res, err := f.s.TriggerInstall(ctx, f.tenant, "user:ada@acme", f.depID, TriggerScope{All: true}, "now")
	if err != nil || res.Requested != 1 {
		t.Fatalf("emergency install = %+v, %v", res, err)
	}
	if c := f.count(t, `select count(*) from audit_log where action = 'target.install_requested' and detail like '%bypasses_maintenance_window%'`); c != 1 {
		t.Fatalf("bypass audit rows = %d, want 1", c)
	}

	if _, err := f.s.DeploymentAction(ctx, f.tenant, "user:ada@acme", f.depID, "cancel", "finished the check"); err != nil {
		t.Fatal(err)
	}
	created, err := f.s.CreateDeployment(ctx, f.tenant, "user:ada@acme", NewDeployment{
		PackageID: f.packageI, Name: "urgent", AdminOnly: true, Emergency: true,
		Justification: "the package cannot wait",
		Rings:         []Ring{{Name: "all", Groups: []string{"all"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.ApproveDeployment(ctx, f.tenant, "user:bob@acme", created.DeploymentID, "approved as emergency"); err != nil {
		t.Fatal(err)
	}
	if c := f.count(t, `select count(*) from audit_log where action = 'deployment.activated' and detail like '%bypasses_maintenance_window%'`); c != 1 {
		t.Fatalf("activation audit rows = %d, want 1", c)
	}
}
