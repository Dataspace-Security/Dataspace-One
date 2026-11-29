package maintenance

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
	"github.com/dataspace-security/dssone/internal/server/notify"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
)

// The coverage alert sweep, against a real database: a device that develops a
// gap is notified about once its gap has lasted a pass, once, and not again
// for a day however it flaps, nor ever while the same gap stands; a person who switched the kind off hears
// nothing; and one tenant's devices never reach another's feed.

func coverageEnv(t *testing.T) (*storetest.Env, *notify.Service) {
	t.Helper()
	env := storetest.NewIsolatedEnv(t, "coveragesweep")
	return env, notify.New(env.DB, notify.Options{SyncDelivery: true, Log: slog.New(slog.DiscardHandler)})
}

func gappedDevice(t *testing.T, db *store.DB, tenant store.Tenant, name string, at time.Time) store.Device {
	t.Helper()
	ctx := context.Background()
	d, err := db.EnrollDevice(ctx, store.Device{
		TenantID: tenant.ID, MachineID: name, Hostname: name, OS: "windows", Mode: "monitor",
	})
	if err != nil {
		t.Fatalf("enroll: %v", err)
	}
	// Reporting, extension missing: one gap.
	if err := db.Heartbeat(ctx, tenant.ID, d.ID, at, 1, store.DeviceHealth{ExtensionOK: false}); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	return d
}

func feed(t *testing.T, db *store.DB, tenantID, userID uuid.UUID) []store.Notification {
	t.Helper()
	rows, _, err := db.ListNotifications(context.Background(), tenantID, userID, false, 50)
	if err != nil {
		t.Fatalf("feed: %v", err)
	}
	var out []store.Notification
	for _, n := range rows {
		if n.Kind == string(notify.DeviceCoverageGap) {
			out = append(out, n)
		}
	}
	return out
}

func TestCoverageSweepNotifiesOnceAGapHasSettledAndThenStaysQuiet(t *testing.T) {
	env, notifier := coverageEnv(t)
	db := env.DB
	ctx := context.Background()
	tenant := env.NewTenant(t, "alpha-coverage")
	admin, err := db.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "admin@alpha.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}

	t0 := time.Now()
	d := gappedDevice(t, db, tenant, "pune-fin-07", t0)

	// First pass: the gap is recorded and nobody is told yet.
	got, err := SweepTenantCoverage(ctx, db, notifier, tenant.ID, t0)
	if err != nil || len(got) != 0 {
		t.Fatalf("first pass notified %v, %v", got, err)
	}
	if n := feed(t, db, tenant.ID, admin.ID); len(n) != 0 {
		t.Fatalf("notified before the gap settled: %v", n)
	}

	// A pass later it has settled: one notice naming the device and the gap.
	t1 := t0.Add(CoverageSettleFor + time.Minute)
	if err := db.Heartbeat(ctx, tenant.ID, d.ID, t1, 1, store.DeviceHealth{ExtensionOK: false}); err != nil {
		t.Fatal(err)
	}
	got, err = SweepTenantCoverage(ctx, db, notifier, tenant.ID, t1)
	if err != nil || len(got) != 1 || got[0] != d.ID {
		t.Fatalf("second pass notified %v, %v", got, err)
	}
	n := feed(t, db, tenant.ID, admin.ID)
	if len(n) != 1 {
		t.Fatalf("feed = %v, want one notice", n)
	}
	if !strings.Contains(n[0].Title, "pune-fin-07") || !strings.Contains(n[0].Body, "browser extension not reporting") ||
		!strings.Contains(n[0].Link, d.ID.String()) {
		t.Errorf("notice = %+v", n[0])
	}

	// Still gapped: no second notice.
	t2 := t1.Add(CoverageSweepInterval)
	if err := db.Heartbeat(ctx, tenant.ID, d.ID, t2, 1, store.DeviceHealth{ExtensionOK: false}); err != nil {
		t.Fatal(err)
	}
	if got, _ := SweepTenantCoverage(ctx, db, notifier, tenant.ID, t2); len(got) != 0 {
		t.Fatalf("a standing gap was notified again: %v", got)
	}

	// Flap: the extension comes back, then goes again within the day. One
	// notice a day, not one per flap.
	t3 := t2.Add(CoverageSweepInterval)
	if err := db.Heartbeat(ctx, tenant.ID, d.ID, t3, 1, store.DeviceHealth{ExtensionOK: true}); err != nil {
		t.Fatal(err)
	}
	if got, _ := SweepTenantCoverage(ctx, db, notifier, tenant.ID, t3); len(got) != 0 {
		t.Fatalf("a recovered device was notified: %v", got)
	}
	t4 := t3.Add(CoverageSweepInterval)
	if err := db.Heartbeat(ctx, tenant.ID, d.ID, t4, 1, store.DeviceHealth{ExtensionOK: false}); err != nil {
		t.Fatal(err)
	}
	SweepTenantCoverage(ctx, db, notifier, tenant.ID, t4)
	t5 := t4.Add(CoverageSettleFor + time.Minute)
	if err := db.Heartbeat(ctx, tenant.ID, d.ID, t5, 1, store.DeviceHealth{ExtensionOK: false}); err != nil {
		t.Fatal(err)
	}
	if got, _ := SweepTenantCoverage(ctx, db, notifier, tenant.ID, t5); len(got) != 0 {
		t.Fatalf("a flapping device was notified twice in a day: %v", got)
	}
	if n := feed(t, db, tenant.ID, admin.ID); len(n) != 1 {
		t.Fatalf("feed has %d notices, want 1", len(n))
	}

	// A day after the notice, a gap that is still there may be said again.
	t6 := t1.Add(CoverageQuietFor + time.Minute)
	if err := db.Heartbeat(ctx, tenant.ID, d.ID, t6, 1, store.DeviceHealth{ExtensionOK: false}); err != nil {
		t.Fatal(err)
	}
	if got, _ := SweepTenantCoverage(ctx, db, notifier, tenant.ID, t6); len(got) != 1 {
		t.Fatalf("a day later: notified %v, want the device again", got)
	}
}

// A gap that stands, unchanged, is one notice, not one a day (N1): the
// feed said "8 devices developed a coverage gap" on 26 and 27 Nov.
func TestCoverageSweepDoesNotRepeatAStandingGapDaily(t *testing.T) {
	env, notifier := coverageEnv(t)
	db := env.DB
	ctx := context.Background()
	tenant := env.NewTenant(t, "alpha-standing")
	admin, err := db.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "admin@alpha.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	d := gappedDevice(t, db, tenant, "rr-linux-02", t0)
	SweepTenantCoverage(ctx, db, notifier, tenant.ID, t0)
	t1 := t0.Add(CoverageSettleFor + time.Minute)
	if err := db.Heartbeat(ctx, tenant.ID, d.ID, t1, 1, store.DeviceHealth{ExtensionOK: false}); err != nil {
		t.Fatal(err)
	}
	if got, _ := SweepTenantCoverage(ctx, db, notifier, tenant.ID, t1); len(got) != 1 {
		t.Fatalf("the settled gap was not notified: %v", got)
	}
	for day := 1; day <= 3; day++ {
		at := t1.Add(time.Duration(day)*CoverageQuietFor + time.Minute)
		if err := db.Heartbeat(ctx, tenant.ID, d.ID, at, 1, store.DeviceHealth{ExtensionOK: false}); err != nil {
			t.Fatal(err)
		}
		if got, _ := SweepTenantCoverage(ctx, db, notifier, tenant.ID, at); len(got) != 0 {
			t.Fatalf("day %d: a standing gap was notified again: %v", day, got)
		}
	}
	if n := feed(t, db, tenant.ID, admin.ID); len(n) != 1 {
		t.Fatalf("feed has %d coverage notices, want 1", len(n))
	}
}

func TestCoverageSweepSummarisesManyDevicesInOneNotice(t *testing.T) {
	env, notifier := coverageEnv(t)
	db := env.DB
	ctx := context.Background()
	tenant := env.NewTenant(t, "alpha-coverage-many")
	admin, err := db.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: "admin@many.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	for _, name := range []string{"a-1", "a-2", "a-3", "a-4", "a-5", "a-6", "a-7"} {
		gappedDevice(t, db, tenant, name, t0)
	}
	SweepTenantCoverage(ctx, db, notifier, tenant.ID, t0)
	got, err := SweepTenantCoverage(ctx, db, notifier, tenant.ID, t0.Add(CoverageSettleFor+time.Minute))
	if err != nil || len(got) != 7 {
		t.Fatalf("notified %d devices, %v", len(got), err)
	}
	n := feed(t, db, tenant.ID, admin.ID)
	if len(n) != 1 {
		t.Fatalf("%d notices for one pass, want 1", len(n))
	}
	if !strings.HasPrefix(n[0].Title, "7 devices") || !strings.Contains(n[0].Body, "and 2 more") ||
		n[0].Link != "/devices?coverage=gaps" {
		t.Errorf("notice = %+v", n[0])
	}
}

func TestCoverageSweepRespectsPreferencesAndTenants(t *testing.T) {
	env, notifier := coverageEnv(t)
	db := env.DB
	ctx := context.Background()
	a := env.NewTenant(t, "alpha-coverage-prefs")
	b := env.NewTenant(t, "beta-coverage-prefs")
	quiet, err := db.CreateUser(ctx, store.User{TenantID: a.ID, Email: "quiet@alpha.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	loud, err := db.CreateUser(ctx, store.User{TenantID: a.ID, Email: "loud@alpha.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := db.CreateUser(ctx, store.User{TenantID: b.ID, Email: "admin@beta.example", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.SetNotificationPreferences(ctx, a.ID, quiet.ID, []store.NotificationPreference{
		{Kind: string(notify.DeviceCoverageGap), Email: false, Timing: notify.TimingDaily},
	}); err != nil {
		t.Fatalf("save preference (is the kind in the schema's check?): %v", err)
	}

	t0 := time.Now()
	gappedDevice(t, db, a, "alpha-gap", t0)

	reg := metrics.New()
	log := slog.New(slog.DiscardHandler)
	coverageSweepOnce(ctx, db, notifier, log, reg, t0)
	coverageSweepOnce(ctx, db, notifier, log, reg, t0.Add(CoverageSettleFor+time.Minute))

	if n := feed(t, db, a.ID, loud.ID); len(n) != 1 {
		t.Errorf("the admin with defaults got %d notices", len(n))
	}
	if n := feed(t, db, a.ID, quiet.ID); len(n) != 0 {
		t.Errorf("the admin who switched it off got %d notices", len(n))
	}
	if n := feed(t, db, b.ID, other.ID); len(n) != 0 {
		t.Errorf("tenant B was told about tenant A's device: %v", n)
	}
	if out := reg.Render(); !strings.Contains(out, `dssone_worker_runs_total{worker="coverage"} 2`) ||
		strings.Contains(out, `dssone_worker_errors_total{worker="coverage"}`) {
		t.Errorf("worker metric:\n%s", out)
	}
}
