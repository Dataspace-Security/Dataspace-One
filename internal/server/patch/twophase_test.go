package patch

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The DB tests below need Postgres (storetest) like patch_test.go and reuse the
// dlFixture from download_test.go (an active deployment, one pending target
// and a registered endpoint for f.device). They have NOT been run on the
// authoring host, which has no Go toolchain.

// --- no database ------------------------------------------------------------

func TestCheckDefer(t *testing.T) {
	now := time.Date(2025, 3, 10, 12, 0, 0, 0, time.UTC)
	dl := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	at := dl
	cases := []struct {
		name      string
		dep       Deployment
		requested string
		wantOK    bool
		wantAt    time.Time // when wantOK
	}{
		{"within step", Deployment{NewDeployment: NewDeployment{Deadline: dl(48 * time.Hour), DeferStepMinutes: 240}},
			at(time.Hour), true, now.Add(time.Hour)},
		{"clamped to the step", Deployment{NewDeployment: NewDeployment{Deadline: dl(48 * time.Hour), DeferStepMinutes: 240}},
			at(30 * time.Hour), true, now.Add(4 * time.Hour)},
		{"default step when unset", Deployment{NewDeployment: NewDeployment{Deadline: dl(48 * time.Hour)}},
			at(30 * time.Hour), true, now.Add(DefaultDeferStepMinutes * time.Minute)},
		{"admin only", Deployment{NewDeployment: NewDeployment{AdminOnly: true, Deadline: dl(48 * time.Hour)}},
			at(time.Hour), false, time.Time{}},
		{"no deadline", Deployment{}, at(time.Hour), false, time.Time{}},
		{"deadline passed", Deployment{NewDeployment: NewDeployment{Deadline: dl(-time.Minute)}},
			at(time.Hour), false, time.Time{}},
		{"deadline is now", Deployment{NewDeployment: NewDeployment{Deadline: dl(0)}},
			at(time.Hour), false, time.Time{}},
		{"past the deadline", Deployment{NewDeployment: NewDeployment{Deadline: dl(2 * time.Hour)}},
			at(3 * time.Hour), false, time.Time{}},
		{"in the past", Deployment{NewDeployment: NewDeployment{Deadline: dl(48 * time.Hour)}},
			at(-time.Minute), false, time.Time{}},
		{"unparseable", Deployment{NewDeployment: NewDeployment{Deadline: dl(48 * time.Hour)}},
			"tomorrow", false, time.Time{}},
	}
	for _, c := range cases {
		got, why := checkDefer(c.dep, c.requested, now)
		if c.wantOK {
			if why != "" || !got.Equal(c.wantAt) {
				t.Errorf("%s: got (%v, %q), want %v accepted", c.name, got, why, c.wantAt)
			}
		} else if why == "" {
			t.Errorf("%s: deferral was accepted (%v), want refused", c.name, got)
		}
	}
}

func TestDeploymentDeliveryPolicyValidation(t *testing.T) {
	base := func() NewDeployment {
		return NewDeployment{PackageID: "p", Name: "n", Rings: []Ring{{Name: "r", Groups: []string{"all"}}}}
	}
	deadline := time.Now().Add(72 * time.Hour).UTC().Format(time.RFC3339)

	n := base()
	if err := n.validate(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("user-deferrable install without a deadline = %v, want ErrInvalid", err)
	}
	n = base()
	n.AdminOnly = true
	if err := n.validate(); err != nil || n.DeferStepMinutes != DefaultDeferStepMinutes {
		t.Fatalf("admin-only install = %v, step %d; want ok and the default step", err, n.DeferStepMinutes)
	}
	n = base()
	n.Deadline = deadline
	if err := n.validate(); err != nil {
		t.Fatalf("install with a deadline: %v", err)
	}
	n = base()
	n.Deadline = deadline
	n.Operation, n.Justification = "rollback", "bad content"
	if err := n.validate(); err != nil || !n.AdminOnly {
		t.Fatalf("rollback = %v, admin_only %v; want ok and forced admin-only", err, n.AdminOnly)
	}
	for _, step := range []int{1, 4, 10081} {
		n = base()
		n.AdminOnly, n.DeferStepMinutes = true, step
		if err := n.validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("defer_step_minutes %d = %v, want ErrInvalid", step, err)
		}
	}
	n = base()
	n.AdminOnly, n.BandwidthKbps = true, -1
	if err := n.validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("negative bandwidth = %v, want ErrInvalid", err)
	}
}

func TestTargetOverdue(t *testing.T) {
	now := time.Date(2025, 3, 10, 12, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour).Format(time.RFC3339)
	future := now.Add(time.Hour).Format(time.RFC3339)
	for _, c := range []struct {
		state, deadline string
		want            bool
	}{
		{StateStaged, past, true},
		{StateDeferred, past, true},
		{StateStaged, future, false},
		{StateStaged, "", false},
		{StateInstalled, past, false},
		{StateVerified, past, false},
		{StateNotApplicable, past, false},
	} {
		if got := targetOverdue(c.state, c.deadline, now); got != c.want {
			t.Errorf("targetOverdue(%s, %q) = %v, want %v", c.state, c.deadline, got, c.want)
		}
	}
}

// --- database ---------------------------------------------------------------

func (f *dlFixture) seedDevice(t *testing.T) {
	t.Helper()
	f.exec(t, `insert into devices (id, tenant_id, machine_id, hostname, os) values ($1, $2, $3, 'host', 'windows')`,
		f.device, f.tenant, "m-"+f.device.String())
}

func (f *dlFixture) setState(t *testing.T, state string) {
	t.Helper()
	f.exec(t, `update patch_targets set state = $3 where deployment_id = $1 and endpoint_id = $2`,
		f.depID, f.device.String(), state)
}

func (f *dlFixture) target(t *testing.T) (state string, attempts int, deferredUntil string) {
	t.Helper()
	err := f.s.db.InTenant(context.Background(), f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select state, attempts, deferred_until from patch_targets where deployment_id = $1 and endpoint_id = $2`,
			f.depID, f.device.String()).Scan(&state, &attempts, &deferredUntil)
	})
	if err != nil {
		t.Fatalf("read target: %v", err)
	}
	return
}

func (f *dlFixture) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	err := f.s.db.InTenant(context.Background(), f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, q, args...).Scan(&n)
	})
	if err != nil {
		t.Fatalf("count: %v", err)
	}
	return n
}

func (f *dlFixture) report(state string) SyncRequest {
	return SyncRequest{Targets: []ReportTarget{{DeploymentID: f.depID, PackageID: f.packageI, State: state}}}
}

func TestSyncTransitions(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()

	cases := []struct {
		from, to string
		ok       bool
	}{
		{StateAssigned, StateDownloading, true},
		{StateDownloading, StateStaged, true},
		{StateStaged, StateInstalling, true},
		{StateInstalling, StateInstalled, true},
		{StateInstalling, StatePendingReboot, true},
		// P10: wusa must wait for a restart (not_applicable is covered by
		// TestSyncNotApplicableAndRestartWaitUseNoRetry: it completes the
		// fixture's one-target deployment).
		{StateInstalling, StateDeferred, true},
		// Illegal, stale or server-owned: ignored and reported back.
		{StatePending, StateStaged, false},
		{StatePending, StateDownloading, false},
		{StateAssigned, StateInstalled, false},
		{StateInstalled, StateStaged, false},
		{StateStaged, StateDownloading, false},
		{StateStaged, StateNotApplicable, false},
		{StateStaged, StateVerified, false},
		{StateStaged, StateAssigned, false},
	}
	for _, c := range cases {
		f.setState(t, c.from)
		resp, err := f.s.Sync(ctx, f.tenant, f.device, f.report(c.to))
		if err != nil {
			t.Fatalf("%s -> %s: sync: %v", c.from, c.to, err)
		}
		got, _, _ := f.target(t)
		_, rejected := resp.Reject[f.depID]
		if c.ok && (got != c.to || rejected) {
			t.Errorf("%s -> %s: state %s, rejected %v; want accepted", c.from, c.to, got, rejected)
		}
		if !c.ok && (got != c.from || !rejected) {
			t.Errorf("%s -> %s: state %s, rejected %v; want ignored and rejected", c.from, c.to, got, rejected)
		}
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'target.installed'`); n != 1 {
		t.Errorf("target.installed audit rows = %d, want 1", n)
	}
}

func TestSyncDuplicateReportIsIdempotent(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	f.setState(t, StateStaged)
	resp, err := f.s.Sync(context.Background(), f.tenant, f.device, f.report(StateStaged))
	if err != nil {
		t.Fatal(err)
	}
	if _, rejected := resp.Reject[f.depID]; rejected {
		t.Fatalf("a repeat of the current state was rejected: %v", resp.Reject)
	}
	if got, _, _ := f.target(t); got != StateStaged {
		t.Fatalf("state = %s, want staged", got)
	}
}

func TestSyncFailureRequeuesUntilRetriesRunOut(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()

	f.setState(t, StateDownloading)
	f.exec(t, `update patch_deployments set max_retries = 1 where deployment_id = $1`, f.depID)
	if _, err := f.s.Sync(ctx, f.tenant, f.device, f.report(StateFailed)); err != nil {
		t.Fatal(err)
	}
	if st, attempts, _ := f.target(t); st != StatePending || attempts != 1 {
		t.Fatalf("first failure: state %s attempts %d, want pending/1 (retry while attempts <= max_retries)", st, attempts)
	}

	f.setState(t, StateInstalling)
	if _, err := f.s.Sync(ctx, f.tenant, f.device, f.report(StateFailed)); err != nil {
		t.Fatal(err)
	}
	if st, attempts, _ := f.target(t); st != StateFailed || attempts != 2 {
		t.Fatalf("second failure: state %s attempts %d, want failed/2 (retries exhausted)", st, attempts)
	}
}

// P10: "not applicable" and a wait for a restart use no retry and raise no
// failure; a staged non-MSU cannot claim a restart wait to dodge the defer
// rules.
func TestSyncNotApplicableAndRestartWaitUseNoRetry(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	f.exec(t, `update patch_deployments set max_retries = 0, admin_only = true where deployment_id = $1`, f.depID)

	f.setState(t, StateInstalling)
	if _, err := f.s.Sync(ctx, f.tenant, f.device, f.report(StateDeferred)); err != nil {
		t.Fatal(err)
	}
	if st, attempts, du := f.target(t); st != StateDeferred || attempts != 0 || du != "" {
		t.Fatalf("restart wait: state %s attempts %d until %q, want deferred/0/\"\"", st, attempts, du)
	}

	// The fixture's package is an MSU: from staged it may wait for the
	// restart an earlier MSU asked for.
	f.setState(t, StateStaged)
	resp, err := f.s.Sync(ctx, f.tenant, f.device, f.report(StateDeferred))
	if err != nil {
		t.Fatal(err)
	}
	if st, _, _ := f.target(t); st != StateDeferred {
		t.Fatalf("staged MSU restart wait: state %s, rejected %v", st, resp.Reject)
	}

	// Any other kind: from staged, an empty deferral is a user's deferral
	// and the admin-only rule refuses it.
	f.exec(t, `update patch_packages set kind = 'deb' where package_id = $1`, f.packageI)
	f.setState(t, StateStaged)
	resp, err = f.s.Sync(ctx, f.tenant, f.device, f.report(StateDeferred))
	if err != nil {
		t.Fatal(err)
	}
	if _, rejected := resp.Reject[f.depID]; !rejected {
		t.Fatal("a staged non-MSU deferral with no time was accepted on an admin-only deployment")
	}

	// Last: not_applicable completes the fixture's one-target deployment.
	f.setState(t, StateInstalling)
	if _, err := f.s.Sync(ctx, f.tenant, f.device, f.report(StateNotApplicable)); err != nil {
		t.Fatal(err)
	}
	if st, attempts, _ := f.target(t); st != StateNotApplicable || attempts != 0 {
		t.Fatalf("not applicable: state %s attempts %d, want not_applicable/0", st, attempts)
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'target.failed'`); n != 0 {
		t.Fatalf("target.failed audit rows = %d, want 0", n)
	}
}

func TestSyncDeferEnforcedOnTheServer(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	now := time.Now().UTC()
	rfc := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }

	cases := []struct {
		name      string
		adminOnly bool
		deadline  string
		until     string
		wantOK    bool
	}{
		{"accepted", false, rfc(48 * time.Hour), rfc(time.Hour), true},
		{"past the deadline", false, rfc(2 * time.Hour), rfc(3 * time.Hour), false},
		{"admin only", true, rfc(48 * time.Hour), rfc(time.Hour), false},
		{"no deadline", false, "", rfc(time.Hour), false},
		{"deadline already passed", false, rfc(-time.Minute), rfc(time.Hour), false},
	}
	rejectedBefore := 0
	for _, c := range cases {
		f.setState(t, StateStaged)
		f.exec(t, `update patch_targets set deferred_until = '', defer_count = 0 where deployment_id = $1`, f.depID)
		f.exec(t, `update patch_deployments set admin_only = $2, deadline = $3 where deployment_id = $1`, f.depID, c.adminOnly, c.deadline)
		req := f.report(StateDeferred)
		req.Targets[0].DeferredUntil = c.until
		resp, err := f.s.Sync(ctx, f.tenant, f.device, req)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		st, _, du := f.target(t)
		_, rejected := resp.Reject[f.depID]
		if c.wantOK && (st != StateDeferred || du != c.until || rejected) {
			t.Errorf("%s: state %s until %q rejected %v; want deferred until %s", c.name, st, du, rejected, c.until)
		}
		if !c.wantOK {
			if st != StateStaged || du != "" || !rejected {
				t.Errorf("%s: state %s until %q rejected %v; want refused and still staged", c.name, st, du, rejected)
			}
			rejectedBefore++
			if n := f.count(t, `select count(*) from audit_log where action = 'patch.defer_rejected'`); n != rejectedBefore {
				t.Errorf("%s: patch.defer_rejected audit rows = %d, want %d", c.name, n, rejectedBefore)
			}
		}
	}

	// A far-future request inside the deadline is clamped to the step.
	f.setState(t, StateStaged)
	f.exec(t, `update patch_deployments set admin_only = false, deadline = $2, defer_step_minutes = 60 where deployment_id = $1`,
		f.depID, rfc(72*time.Hour))
	req := f.report(StateDeferred)
	req.Targets[0].DeferredUntil = rfc(50 * time.Hour)
	if _, err := f.s.Sync(ctx, f.tenant, f.device, req); err != nil {
		t.Fatal(err)
	}
	_, _, du := f.target(t)
	got, err := time.Parse(time.RFC3339, du)
	if err != nil || got.Before(now.Add(59*time.Minute)) || got.After(now.Add(61*time.Minute)) {
		t.Fatalf("clamped deferred_until = %q (%v), want about now+60m", du, err)
	}
}

func TestSyncRegistersEndpointWithGroups(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	ctx := context.Background()
	gid := uuid.New()
	f.exec(t, `insert into device_groups (id, tenant_id, name) values ($1, $2, 'pilot')`, gid, f.tenant)
	f.exec(t, `insert into devices (id, tenant_id, device_group_id, machine_id, hostname, os) values ($1, $2, $3, $4, 'host', 'windows')`,
		f.device, f.tenant, gid, "m-"+f.device.String())

	resp, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{Hostname: "pc-7", OS: "Windows", Arch: "x64", Build: 26100,
		Inventory: []InventoryItem{{Kind: "kb", ID: "KB1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Cancel) != 0 {
		t.Fatalf("unexpected cancellations %v", resp.Cancel)
	}
	var groups, host, osName, inv string
	err = f.s.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select groups, hostname, os, inventory from patch_endpoints where endpoint_id = $1`,
			f.device.String()).Scan(&groups, &host, &osName, &inv)
	})
	if err != nil {
		t.Fatal(err)
	}
	if groups != `["pilot"]` || host != "pc-7" || osName != "windows" || !strings.Contains(inv, "KB1") {
		t.Fatalf("endpoint = groups %s host %s os %s inventory %s", groups, host, osName, inv)
	}
}

func TestSyncUnknownDeviceIsNotFound(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	if _, err := f.s.Sync(context.Background(), f.tenant, uuid.New(), SyncRequest{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("sync for a device that is not enrolled = %v, want ErrNotFound", err)
	}
}

func TestSyncCancelsWithdrawnAssignmentsOnce(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	f.setState(t, StateStaged)
	f.exec(t, `update patch_deployments set state = 'cancelled' where deployment_id = $1`, f.depID)

	resp, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Cancel) != 1 || resp.Cancel[0] != f.depID {
		t.Fatalf("cancel = %v, want [%s]", resp.Cancel, f.depID)
	}
	resp, err = f.s.Sync(ctx, f.tenant, f.device, SyncRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Cancel) != 0 {
		t.Fatalf("cancellation repeated: %v", resp.Cancel)
	}

	// A revoked package cancels an active install deployment's staged copy too.
	f.exec(t, `update patch_deployments set state = 'active' where deployment_id = $1`, f.depID)
	f.exec(t, `update patch_targets set detail = '' where deployment_id = $1`, f.depID)
	f.exec(t, `update patch_packages set state = 'revoked' where package_id = $1`, f.packageI)
	resp, err = f.s.Sync(ctx, f.tenant, f.device, SyncRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Cancel) != 1 {
		t.Fatalf("revoked package: cancel = %v, want the deployment", resp.Cancel)
	}
}

func TestSyncCannotTouchAnotherTenantsTarget(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	f.setState(t, StateStaged)

	env := storetest.Start(t)
	other := env.NewTenant(t, "sync-b-"+uuid.NewString()[:8])
	devB := uuid.New()
	err := f.s.db.InTenant(context.Background(), other.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into devices (id, tenant_id, machine_id, hostname, os) values ($1, $2, $3, 'b', 'windows')`,
			devB, other.ID, "m-"+devB.String())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}

	// Tenant B's device reports on tenant A's deployment id.
	req := f.report(StateInstalling)
	resp, err := f.s.Sync(context.Background(), other.ID, devB, req)
	if err != nil {
		t.Fatal(err)
	}
	if why := resp.Reject[f.depID]; why != "no such assignment" {
		t.Fatalf("cross-tenant report: reject = %q, want %q", why, "no such assignment")
	}
	if st, _, _ := f.target(t); st != StateStaged {
		t.Fatalf("tenant A's target moved to %s", st)
	}
	// Tenant B's device never became tenant A's endpoint.
	if n := f.count(t, `select count(*) from patch_endpoints where endpoint_id = $1`, devB.String()); n != 0 {
		t.Fatalf("tenant A sees tenant B's endpoint (%d rows)", n)
	}
}

// --- admin trigger ----------------------------------------------------------

type wakeLog struct {
	mu   sync.Mutex
	devs []uuid.UUID
}

func (w *wakeLog) notify(_, device uuid.UUID) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.devs = append(w.devs, device)
}

func TestTriggerInstallOnlyTouchesStagedOrDeferred(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	wake := &wakeLog{}
	f.s.notify = wake.notify
	all := TriggerScope{All: true}

	if _, err := f.s.TriggerInstall(ctx, f.tenant, "user:admin@acme", f.depID, all, " "); !errors.Is(err, ErrInvalid) {
		t.Fatalf("missing reason = %v, want ErrInvalid", err)
	}
	if _, err := f.s.TriggerInstall(ctx, f.tenant, "user:admin@acme", f.depID, TriggerScope{}, "why"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty scope = %v, want ErrInvalid", err)
	}

	// Nothing is staged yet: pending, assigned and downloading are never installed.
	for _, st := range []string{StatePending, StateAssigned, StateDownloading, StateInstalled} {
		f.setState(t, st)
		res, err := f.s.TriggerInstall(ctx, f.tenant, "user:admin@acme", f.depID, all, "patch window moved up")
		if err != nil {
			t.Fatalf("%s: %v", st, err)
		}
		if res.Requested != 0 {
			t.Fatalf("%s target was selected for install", st)
		}
	}
	if n := f.count(t, `select count(*) from device_commands where kind = 'install_staged'`); n != 0 {
		t.Fatalf("%d install_staged commands queued for unstaged targets", n)
	}
	if len(wake.devs) != 0 {
		t.Fatalf("devices woken for nothing: %v", wake.devs)
	}

	for _, st := range []string{StateStaged, StateDeferred} {
		f.exec(t, `delete from device_commands where kind = 'install_staged'`)
		f.setState(t, st)
		res, err := f.s.TriggerInstall(ctx, f.tenant, "user:admin@acme", f.depID, all, "emergency fix")
		if err != nil {
			t.Fatalf("%s: %v", st, err)
		}
		if res.Requested != 1 || len(res.Endpoints) != 1 || res.Endpoints[0] != f.device.String() || res.TriggerID == "" {
			t.Fatalf("%s: result %+v, want the one endpoint", st, res)
		}
		if n := f.count(t, `select count(*) from device_commands where kind = 'install_staged' and device_id = $1`, f.device); n != 1 {
			t.Fatalf("%s: install_staged commands = %d, want 1", st, n)
		}
	}
	if len(wake.devs) != 2 || wake.devs[0] != f.device {
		t.Fatalf("woken devices = %v, want the staged device each time", wake.devs)
	}

	var trigger, by string
	err := f.s.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, `select trigger, trigger_by from patch_targets where deployment_id = $1`, f.depID).Scan(&trigger, &by)
	})
	if err != nil || trigger != "admin" || by != "user:admin@acme" {
		t.Fatalf("trigger marks = %q/%q (%v)", trigger, by, err)
	}
	// One deployment-level entry per call that ran with the right state (6),
	// per-target entries only for the two that selected something.
	if n := f.count(t, `select count(*) from audit_log where action = 'deployment.install_triggered'`); n != 6 {
		t.Errorf("deployment.install_triggered rows = %d, want 6", n)
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'target.install_requested'`); n != 2 {
		t.Errorf("target.install_requested rows = %d, want 2", n)
	}
}

func TestTriggerInstallScopeFiltersAndWindow(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	f.setState(t, StateStaged)

	ring1 := 1
	res, err := f.s.TriggerInstall(ctx, f.tenant, "user:a", f.depID, TriggerScope{Ring: &ring1}, "r")
	if err != nil || res.Requested != 0 {
		t.Fatalf("ring 1 filter = %+v, %v; the target is in ring 0", res, err)
	}
	res, err = f.s.TriggerInstall(ctx, f.tenant, "user:a", f.depID, TriggerScope{EndpointIDs: []string{"someone-else"}}, "r")
	if err != nil || res.Requested != 0 {
		t.Fatalf("endpoint filter = %+v, %v", res, err)
	}

	// IgnoreWindow only counts when the deployment allows it.
	res, err = f.s.TriggerInstall(ctx, f.tenant, "user:a", f.depID, TriggerScope{All: true, IgnoreWindow: true}, "r")
	if err != nil || res.IgnoreWindow {
		t.Fatalf("ignore_window honoured on a deployment that forbids it: %+v, %v", res, err)
	}
	f.exec(t, `update patch_deployments set ignore_windows = true where deployment_id = $1`, f.depID)
	res, err = f.s.TriggerInstall(ctx, f.tenant, "user:a", f.depID, TriggerScope{All: true, IgnoreWindow: true}, "r")
	if err != nil || !res.IgnoreWindow || res.Requested != 1 {
		t.Fatalf("ignore_window on a deployment that allows it: %+v, %v", res, err)
	}
}

func TestTriggerInstallRefusals(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	f.setState(t, StateStaged)

	f.exec(t, `update patch_deployments set state = 'paused' where deployment_id = $1`, f.depID)
	if _, err := f.s.TriggerInstall(ctx, f.tenant, "user:a", f.depID, TriggerScope{All: true}, "r"); !errors.Is(err, ErrConflict) {
		t.Fatalf("paused deployment = %v, want ErrConflict", err)
	}
	f.exec(t, `update patch_deployments set state = 'active' where deployment_id = $1`, f.depID)

	env := storetest.Start(t)
	other := env.NewTenant(t, "trig-b-"+uuid.NewString()[:8])
	if _, err := f.s.TriggerInstall(ctx, other.ID, "user:a", f.depID, TriggerScope{All: true}, "r"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("another tenant's deployment = %v, want ErrNotFound", err)
	}
	if st, _, _ := f.target(t); st != StateStaged {
		t.Fatalf("target changed to %s", st)
	}
	if n := f.count(t, `select count(*) from device_commands where kind = 'install_staged'`); n != 0 {
		t.Fatalf("%d commands queued by refused triggers", n)
	}
}

// --- dispatcher -------------------------------------------------------------

func TestDispatchWithoutASignerLeavesTargetsPending(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	n, err := f.s.DispatchPending(context.Background())
	if err != nil {
		t.Fatalf("dispatch: %v", err)
	}
	if n != 0 {
		t.Fatalf("assigned %d targets with no ticket signer", n)
	}
	if st, _, _ := f.target(t); st != StatePending {
		t.Fatalf("target = %s, want pending (fail-safe: nothing is sent unsigned)", st)
	}
	if c := f.count(t, `select count(*) from device_commands where kind = 'update'`); c != 0 {
		t.Fatalf("%d update commands queued without a signed ticket", c)
	}
}

func TestSweepStaleAssignmentsRequeues(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()

	cmd := store.NewID()
	f.exec(t, `insert into device_commands (id, tenant_id, device_id, kind, payload) values ($1, $2, $3, 'update', '{}')`,
		cmd, f.tenant, f.device)
	old := time.Now().Add(-48 * time.Hour).UTC().Format(time.RFC3339Nano)
	f.exec(t, `update patch_targets set state = 'assigned', assigned_at = $3, command_id = $4
		where deployment_id = $1 and endpoint_id = $2`, f.depID, f.device.String(), old, cmd)

	if err := f.s.SweepStaleAssignments(ctx, AssignmentExpiry); err != nil {
		t.Fatalf("sweep: %v", err)
	}
	if st, _, _ := f.target(t); st != StatePending {
		t.Fatalf("stale assignment = %s, want pending", st)
	}
	if n := f.count(t, `select count(*) from device_commands where id = $1 and completed_at is not null`, cmd); n != 1 {
		t.Fatalf("the old command was not superseded")
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'target.assignment_expired'`); n != 1 {
		t.Fatalf("assignment_expired audit rows = %d, want 1", n)
	}

	// A fresh assignment is left alone.
	fresh := time.Now().UTC().Format(time.RFC3339Nano)
	f.exec(t, `update patch_targets set state = 'assigned', assigned_at = $3 where deployment_id = $1 and endpoint_id = $2`,
		f.depID, f.device.String(), fresh)
	if err := f.s.SweepStaleAssignments(ctx, AssignmentExpiry); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := f.target(t); st != StateAssigned {
		t.Fatalf("fresh assignment = %s, want assigned", st)
	}
}

// A device that refuses a ticket never stages anything, so the only trace is
// the failed command. The target must say why instead of sitting in
// "assigned" until the expiry sweep decides the device "did not respond".
func TestFailAssignmentRecordsTheDevicesRefusal(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	f.exec(t, `update patch_deployments set max_retries = 0 where deployment_id = $1`, f.depID)

	cmd := store.NewID()
	f.exec(t, `insert into device_commands (id, tenant_id, device_id, kind, payload) values ($1, $2, $3, 'update', '{}')`,
		cmd, f.tenant, f.device)
	f.exec(t, `update patch_targets set state = 'assigned', assigned_at = $3, command_id = $4
		where deployment_id = $1 and endpoint_id = $2`,
		f.depID, f.device.String(), time.Now().UTC().Format(time.RFC3339Nano), cmd)

	// Some other command's failure touches nothing.
	if err := f.s.FailAssignment(ctx, f.tenant, f.device, store.NewID(), "unrelated"); err != nil {
		t.Fatalf("unmatched command: %v", err)
	}
	if st, _, _ := f.target(t); st != StateAssigned {
		t.Fatalf("an unrelated command moved the target to %s", st)
	}

	const why = "tenant is not entitled to this patch capability"
	if err := f.s.FailAssignment(ctx, f.tenant, f.device, cmd, why); err != nil {
		t.Fatalf("FailAssignment: %v", err)
	}
	if st, attempts, _ := f.target(t); st != StateFailed || attempts != 1 {
		t.Fatalf("refused target = %s after %d attempts, want failed/1", st, attempts)
	}
	if n := f.count(t, `select count(*) from patch_targets where deployment_id = $1 and detail like '%'||$2||'%'`, f.depID, why); n != 1 {
		t.Fatalf("the device's reason is not on the target")
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'target.failed'`); n != 1 {
		t.Fatalf("target.failed audit rows = %d, want 1", n)
	}

	// Answering twice does nothing: the target is no longer assigned.
	if err := f.s.FailAssignment(ctx, f.tenant, f.device, cmd, why); err != nil {
		t.Fatal(err)
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'target.failed'`); n != 1 {
		t.Fatalf("a repeated answer was audited again (%d rows)", n)
	}
}

func (f *dlFixture) addEndpoint(t *testing.T, host, os, inventoryAt, inventory, retiredAt string) {
	t.Helper()
	id := uuid.New()
	f.exec(t, `insert into patch_endpoints (id, tenant_id, endpoint_id, hostname, os, os_version, build, arch,
			groups, site, last_seen, agent_version, enrolled_at, secret_hash, inventory_at, inventory, retired_at)
		values ($1,$2,$3,$4,$5,'Windows 11 (26100.1)',26100,'x64','[]','','now','1.0','now',$6,$7,$8,$9)`,
		store.NewID(), f.tenant, id.String(), host, os, "s-"+id.String(), inventoryAt, inventory, retiredAt)
}

// The Needed-patches report: which approved packages each live endpoint is
// missing. The counts it gives are about live endpoints, a retired one is out
// of scope, an endpoint that never reported an inventory is "cannot confirm"
// rather than "confirmed missing", and an empty report is a list, not null.
func TestNeededReportCountsLiveEndpointsAndHedgesWhereThereIsNoInventory(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	ctx := context.Background()

	// The fixture's own "host" endpoint has never reported an inventory.
	f.addEndpoint(t, "patched", "windows", "2026-01-01T00:00:00Z", `[{"kind":"kb","id":"KB1","name":"KB1","version":""}]`, "")
	f.addEndpoint(t, "missing", "windows", "2026-01-01T00:00:00Z", `[]`, "")
	f.addEndpoint(t, "retired", "windows", "2026-01-01T00:00:00Z", `[]`, "2026-02-01T00:00:00Z")
	f.addEndpoint(t, "linux-box", "linux", "2026-01-01T00:00:00Z", `[]`, "")

	rep, err := f.s.NeededReport(ctx, f.tenant)
	if err != nil {
		t.Fatalf("NeededReport: %v", err)
	}
	// host, patched, missing, linux-box are live; retired is not counted.
	if rep.TotalEndpoints != 4 {
		t.Errorf("total endpoints = %d, want 4 live ones (the retired one is out of scope)", rep.TotalEndpoints)
	}
	got := map[string]NeededEndpoint{}
	for _, e := range rep.Endpoints {
		got[e.Hostname] = e
	}
	if _, ok := got["patched"]; ok {
		t.Error("an endpoint that already shows the KB is reported as needing it")
	}
	if _, ok := got["retired"]; ok {
		t.Error("a retired endpoint is in the report")
	}
	if _, ok := got["linux-box"]; ok {
		t.Error("an endpoint the package does not apply to is in the report")
	}
	missing, ok := got["missing"]
	if !ok || len(missing.Packages) != 1 || missing.Packages[0].Reason != "not installed" {
		t.Fatalf("the endpoint with an inventory and no KB: %+v", missing)
	}
	host, ok := got["host"]
	if !ok || len(host.Packages) != 1 ||
		!strings.Contains(host.Packages[0].Reason, "no inventory reported") {
		t.Fatalf("an endpoint with no inventory must say it cannot be confirmed: %+v", host)
	}
	if rep.TotalNeeded != 2 || rep.InventoryUnreported != 1 || rep.TotalApproved != 1 {
		t.Errorf("needed=%d unreported=%d approved=%d, want 2 / 1 / 1", rep.TotalNeeded, rep.InventoryUnreported, rep.TotalApproved)
	}

	// Nothing approved, nothing needed, and the list is empty, not null.
	f.exec(t, `update patch_packages set state = 'revoked'`)
	rep, err = f.s.NeededReport(ctx, f.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Endpoints == nil || len(rep.Endpoints) != 0 || rep.TotalNeeded != 0 || rep.TotalApproved != 0 {
		t.Errorf("an empty catalogue gave %+v", rep)
	}
}
