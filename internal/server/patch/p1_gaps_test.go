package patch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Tests for the PRD P1 patch gaps closed together: blackouts (10.3), pre/post
// scripts (10.4), failure handling and stops (22), Wake-on-LAN and the
// nearest source (35), encryption escrow (41), self-service (42) and rule
// filters (44). The DB-backed ones need Postgres (storetest).

// --- blackouts: pure ----------------------------------------------------

func TestBlackoutActiveOnItsOwnCalendar(t *testing.T) {
	kolkata, _ := time.LoadLocation("Asia/Kolkata")
	at := func(s string) time.Time {
		tm, err := time.ParseInLocation("2006-01-02T15:04", s, kolkata)
		if err != nil {
			t.Fatal(err)
		}
		return tm
	}
	oneOff := Blackout{Name: "freeze", Recurrence: RecurNone, Timezone: "Asia/Kolkata",
		StartsLocal: "2026-12-24T18:00", EndsLocal: "2026-12-26T09:00"}
	newYear := Blackout{Name: "new year", Recurrence: RecurYearly, Timezone: "Asia/Kolkata",
		StartsLocal: "2000-12-31T00:00", EndsLocal: "2000-01-02T00:00"}
	fridays := Blackout{Name: "friday pm", Recurrence: RecurWeekly, Timezone: "Asia/Kolkata",
		Days: []string{"fri"}, DayStart: "13:00", DayEnd: "23:59"}
	cases := []struct {
		b    Blackout
		at   time.Time
		want bool
	}{
		{oneOff, at("2026-12-24T17:59"), false},
		{oneOff, at("2026-12-24T18:00"), true},
		{oneOff, at("2026-12-26T08:59"), true},
		{oneOff, at("2026-12-26T09:00"), false},
		// The same instant in UTC is read on the blackout's own calendar.
		{oneOff, at("2026-12-24T18:30").UTC(), true},
		{newYear, at("2027-12-31T10:00"), true},
		{newYear, at("2028-01-01T23:00"), true},
		{newYear, at("2028-01-02T00:01"), false},
		{newYear, at("2028-06-01T00:00"), false},
		{fridays, at("2026-12-11T14:00"), true}, // a Friday
		{fridays, at("2026-12-10T14:00"), false},
		{Blackout{Recurrence: RecurNone, Timezone: "Not/AZone", StartsLocal: "x", EndsLocal: "y"}, time.Now(), true},
	}
	for i, c := range cases {
		if got := c.b.Active(c.at); got != c.want {
			t.Errorf("case %d (%s at %s): active = %v, want %v", i, c.b.Name, c.at, got, c.want)
		}
	}
	emergencyOK := oneOff
	emergencyOK.AllowEmergency = true
	if emergencyOK.holds(at("2026-12-25T00:00"), true) || !oneOff.holds(at("2026-12-25T00:00"), true) {
		t.Fatal("allow_emergency decides whether an emergency deployment waits")
	}
	bad := []Blackout{
		{Name: "", Recurrence: RecurNone, StartsLocal: "2026-01-01T00:00", EndsLocal: "2026-01-02T00:00"},
		{Name: "x", Recurrence: RecurNone, StartsLocal: "2026-01-02T00:00", EndsLocal: "2026-01-01T00:00"},
		{Name: "x", Recurrence: RecurWeekly, Days: []string{"funday"}, DayStart: "10:00", DayEnd: "11:00"},
		{Name: "x", Recurrence: RecurNone, Timezone: "Mars/Olympus", StartsLocal: "2026-01-01T00:00", EndsLocal: "2026-01-02T00:00"},
		{Name: "x", Recurrence: "monthly"},
	}
	for i, b := range bad {
		if err := b.normalize(); !errors.Is(err, ErrInvalid) {
			t.Errorf("bad blackout %d accepted: %v", i, err)
		}
	}
}

// --- rules: pure --------------------------------------------------------

func TestPatchTuesdayAndRuleFilters(t *testing.T) {
	utc := time.UTC
	for _, c := range []struct {
		y    int
		m    time.Month
		want int
	}{{2026, time.December, 8}, {2027, time.January, 12}, {2026, time.September, 8}, {2026, time.March, 10}} {
		if got := PatchTuesday(c.y, c.m, utc); got.Day() != c.want || got.Weekday() != time.Tuesday {
			t.Errorf("Patch Tuesday %d-%s = %s, want day %d", c.y, c.m, got, c.want)
		}
	}
	// A patch that arrives before this month's Patch Tuesday waits for it
	// (plus the offset); one that arrives after waits for next month's.
	arrivedEarly := time.Date(2026, 12, 2, 9, 0, 0, 0, utc)
	if got := patchTuesdayTrigger(arrivedEarly, 2, utc); !got.Equal(time.Date(2026, 12, 10, 0, 0, 0, 0, utc)) {
		t.Fatalf("trigger for an early arrival = %s", got)
	}
	arrivedLate := time.Date(2026, 12, 11, 9, 0, 0, 0, utc)
	if got := patchTuesdayTrigger(arrivedLate, 0, utc); !got.Equal(time.Date(2027, 1, 12, 0, 0, 0, 0, utc)) {
		t.Fatalf("trigger for a late arrival = %s", got)
	}

	r := AutoApproveRule{Name: "r", RuleFilters: RuleFilters{Vendors: []string{"Google"}, Products: []string{"chrome"},
		VersionMin: "120.0", VersionMax: "131.0.6778.86", Trigger: TriggerPatchTuesday, PatchTuesdayTZ: "UTC"}}
	u := UpdateRow{Vendor: "google", Title: "Google Chrome 131", Version: "131.0.6778.70"}
	if !r.matches(u) {
		t.Fatal("vendor (any case), product (in the title) and version in range should match")
	}
	for _, v := range []UpdateRow{
		{Vendor: "Mozilla", Title: "Google Chrome 131", Version: "131.0"},
		{Vendor: "Google", Title: "Google Earth", Version: "131.0"},
		{Vendor: "Google", Title: "Chrome", Version: "119.9"},
		{Vendor: "Google", Title: "Chrome", Version: "131.0.6778.87"},
		{Vendor: "Google", Title: "Chrome", Version: ""},
	} {
		if r.matches(v) {
			t.Errorf("rule matched %+v", v)
		}
	}
	if r.due(u, arrivedEarly, time.Date(2026, 12, 7, 0, 0, 0, 0, utc)) || !r.due(u, arrivedEarly, time.Date(2026, 12, 8, 0, 0, 0, 0, utc)) {
		t.Fatal("a Patch Tuesday rule is due from the second Tuesday")
	}
	r.KEVFastTrack = true
	if !r.due(UpdateRow{KEV: []KEVEntry{{CVE: "CVE-1"}}}, arrivedLate, arrivedLate) {
		t.Fatal("a known-exploited patch on a fast-track rule is due at once")
	}
	in := RuleInput{Name: "x", RuleFilters: RuleFilters{Trigger: "lunar"}}
	if err := in.validate(); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "trigger") {
		t.Fatalf("bad trigger accepted: %v", err)
	}
	in = RuleInput{Name: "vendor only", RuleFilters: RuleFilters{Vendors: []string{"Adobe"}}}
	if err := in.validate(); err != nil {
		t.Fatalf("a vendor narrows a rule: %v", err)
	}
	h := RuleHold{Vendor: "Google", Product: "Chrome", Version: "131.0.6778.70"}
	if !h.matches(u) || h.matches(UpdateRow{Vendor: "Google", Title: "Chrome", Version: "131.0.6778.86"}) {
		t.Fatal("a hold on one version holds that version only")
	}
}

func TestRetryBackoffDoublesToACap(t *testing.T) {
	want := []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour}
	for i, w := range want {
		if got := retryBackoff(i + 1); got != w {
			t.Errorf("backoff after %d failures = %s, want %s", i+1, got, w)
		}
	}
	if retryBackoff(20) != retryCap {
		t.Fatal("backoff is capped")
	}
}

// --- DB: stops, blackouts, failures ------------------------------------

func (f *dlFixture) withSealer(t *testing.T) {
	t.Helper()
	sealer, err := pki.NewAESSealer(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(f.s.db, f.s.objects, sealer, Options{})
	if err != nil {
		t.Fatal(err)
	}
	f.s = s
}

func (f *dlFixture) allowed(t *testing.T) bool {
	t.Helper()
	ok, err := f.s.InstallAllowed(context.Background(), f.tenant, f.device, f.depID, f.packageI)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

func (f *dlFixture) gate(t *testing.T) string {
	t.Helper()
	var why string
	err := f.s.db.InTenant(context.Background(), f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		var err error
		why, err = installGateTx(ctx, tx, f.device.String(), time.Now(), false)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return why
}

func TestStopsAndBlackoutsRefuseNewInstalls(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	f.setState(t, StateStaged)
	if !f.allowed(t) || f.gate(t) != "" {
		t.Fatal("a staged target with no stop must be allowed to start")
	}

	// A workspace blackout in force now.
	now := time.Now().UTC()
	b, err := f.s.CreateBlackout(ctx, f.tenant, "user:ada@acme", Blackout{Name: "quarter-end freeze", Timezone: "UTC",
		StartsLocal: now.Add(-time.Hour).Format(localStamp), EndsLocal: now.Add(time.Hour).Format(localStamp)})
	if err != nil || !b.ActiveNow {
		t.Fatalf("blackout = %+v, %v", b, err)
	}
	if f.allowed(t) || !strings.Contains(f.gate(t), "quarter-end freeze") {
		t.Fatal("an install must not start inside a blackout")
	}
	// A blackout for another group does not hold this device.
	other := uuid.New()
	f.exec(t, `insert into device_groups (id, tenant_id, name) values ($1, $2, 'lab')`, other, f.tenant)
	if _, err := f.s.UpdateBlackout(ctx, f.tenant, "user:ada@acme", b.ID, Blackout{Name: "lab freeze", GroupID: &other,
		Timezone: "UTC", StartsLocal: b.StartsLocal, EndsLocal: b.EndsLocal}); err != nil {
		t.Fatal(err)
	}
	if !f.allowed(t) {
		t.Fatal("another group's blackout held this device")
	}
	if err := f.s.DeleteBlackout(ctx, f.tenant, "user:ada@acme", b.ID); err != nil {
		t.Fatal(err)
	}

	// Device stop: assigned work is pulled back, nothing starts.
	if err := f.s.SetDeviceHalt(ctx, f.tenant, "user:ada@acme", f.device, true, " "); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a stop needs a reason: %v", err)
	}
	if err := f.s.SetDeviceHalt(ctx, f.tenant, "user:ada@acme", f.device, true, "investigating a crash"); err != nil {
		t.Fatal(err)
	}
	if f.allowed(t) || f.gate(t) == "" {
		t.Fatal("a stopped device must not start an install")
	}
	halts, _ := f.s.ListDeviceHalts(ctx, f.tenant)
	if len(halts) != 1 || halts[0].Reason != "investigating a crash" {
		t.Fatalf("halts = %+v", halts)
	}
	if err := f.s.SetDeviceHalt(ctx, f.tenant, "user:ada@acme", f.device, false, "crash explained"); err != nil {
		t.Fatal(err)
	}
	if !f.allowed(t) {
		t.Fatal("resumed device still refused")
	}

	// The platform operator's stop covers every workspace.
	if err := f.s.db.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `insert into feature_kill_switches (product, feature, reason) values ('patcher', 'install', 'test')
			on conflict do nothing`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = f.s.db.InSystem(context.Background(), func(ctx context.Context, tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `delete from feature_kill_switches where product = 'patcher' and feature = 'install'`)
			return err
		})
	})
	if f.allowed(t) {
		t.Fatal("the platform stop must refuse an install")
	}
	if on, _ := f.s.GlobalStop(ctx, f.tenant); !on {
		t.Fatal("GlobalStop should read the operator's switch")
	}
	f.setState(t, StateFailed)
	if _, err := f.s.RetryFailed(ctx, f.tenant, "user:ada@acme", f.depID); !errors.Is(err, ErrConflict) {
		t.Fatalf("retry under the platform stop = %v", err)
	}
	for _, a := range []string{"patch.blackout_created", "patch.device_install_halt", "patch.device_install_resume"} {
		if n := f.count(t, `select count(*) from audit_log where action = $1`, a); n != 1 {
			t.Errorf("audit %s = %d", a, n)
		}
	}
}

func TestFailuresBackOffOrDeadLetter(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()

	// A network failure is retried after a backoff, not at once.
	f.setState(t, StateInstalling)
	req := f.report(StateFailed)
	req.Targets[0].Detail = "dial tcp 10.0.0.1:443: connection refused"
	if _, err := f.s.Sync(ctx, f.tenant, f.device, req); err != nil {
		t.Fatal(err)
	}
	var class string
	var next *time.Time
	f.scan(t, `select failure_class, next_attempt_at from patch_targets where deployment_id = $1`, []any{f.depID}, &class, &next)
	if st, attempts, _ := f.target(t); st != StatePending || attempts != 1 || class != "network" || next == nil ||
		next.Before(time.Now().Add(14*time.Minute)) {
		t.Fatalf("after a network failure: %s attempts %d class %q next %v", st, attempts, class, next)
	}

	// A signature failure goes straight to the dead-letter queue.
	f.setState(t, StateInstalling)
	req.Targets[0].Detail = "ignored"
	req.Targets[0].FailureClass = "signature"
	if _, err := f.s.Sync(ctx, f.tenant, f.device, req); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := f.target(t); st != StateFailed {
		t.Fatalf("a signature failure must not be retried (state %s)", st)
	}
	dl, err := f.s.ListDeadLetters(ctx, f.tenant)
	if err != nil || len(dl) != 1 || dl[0].FailureClass != "signature" || dl[0].Retryable {
		t.Fatalf("dead letters = %+v, %v", dl, err)
	}
	if err := f.s.RetryDeadLetter(ctx, f.tenant, "user:ada@acme", f.depID, f.device.String(), "re-signed the package"); err != nil {
		t.Fatal(err)
	}
	if st, attempts, _ := f.target(t); st != StatePending || attempts != 0 {
		t.Fatalf("retried dead letter = %s attempts %d", st, attempts)
	}
	if dl, _ := f.s.ListDeadLetters(ctx, f.tenant); len(dl) != 0 {
		t.Fatalf("queue after retry = %+v", dl)
	}

	// Out of retries: dead-lettered, then abandoned.
	f.exec(t, `update patch_targets set state = 'installing', attempts = 3 where deployment_id = $1`, f.depID)
	req.Targets[0].FailureClass, req.Targets[0].Detail, req.Targets[0].ExitCode = "", "installer exit code 1603", 1603
	if _, err := f.s.Sync(ctx, f.tenant, f.device, req); err != nil {
		t.Fatal(err)
	}
	if dl, _ := f.s.ListDeadLetters(ctx, f.tenant); len(dl) != 1 || dl[0].FailureClass != "exit_code" {
		t.Fatalf("exhausted retries = %+v", dl)
	}
	if err := f.s.AbandonDeadLetter(ctx, f.tenant, "user:ada@acme", f.depID, f.device.String(), "machine is being replaced"); err != nil {
		t.Fatal(err)
	}
	if dl, _ := f.s.ListDeadLetters(ctx, f.tenant); len(dl) != 0 {
		t.Fatal("an abandoned task stays in the queue")
	}
	if n := f.count(t, `select count(*) from audit_log where action in ('patch.dead_letter_retried', 'patch.dead_letter_abandoned')`); n != 2 {
		t.Fatalf("dead-letter audits = %d", n)
	}
}

func (f *dlFixture) scan(t *testing.T, q string, args []any, dest ...any) {
	t.Helper()
	if err := f.s.db.InTenant(context.Background(), f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		return tx.QueryRow(ctx, q, args...).Scan(dest...)
	}); err != nil {
		t.Fatalf("scan: %v", err)
	}
}

func (f *dlFixture) seedScript(t *testing.T, tier, kind string) uuid.UUID {
	t.Helper()
	id := uuid.New()
	f.exec(t, `insert into scripts (id, tenant_id, name, kind) values ($1, $2, $3, $4)`, id, f.tenant, "stop-svc-"+id.String()[:6], kind)
	f.exec(t, `insert into script_versions (tenant_id, script_id, version, shell, tier, body, timeout_seconds, digest)
		values ($1, $2, 1, 'powershell', $3, 'Stop-Service Spooler', 120, $4)`, f.tenant, id, tier, strings.Repeat("a", 64))
	return id
}

func TestPrePostScriptsArePinnedAndSignedIntoTheTicket(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	pre := f.seedScript(t, "change", "single")
	high := f.seedScript(t, "high", "single")
	f.exec(t, `update patch_deployments set state = 'completed' where deployment_id = $1`, f.depID)

	if _, err := f.s.CreateDeployment(ctx, f.tenant, "user:ada@acme", NewDeployment{PackageID: f.packageI, Name: "with high",
		Rings: []Ring{{Name: "all", Groups: []string{"all"}}}, AdminOnly: true, PreScriptID: &high}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a high-tier pre-script must be refused: %v", err)
	}
	d, err := f.s.CreateDeployment(ctx, f.tenant, "user:ada@acme", NewDeployment{PackageID: f.packageI, Name: "with pre",
		Rings: []Ring{{Name: "all", Groups: []string{"all"}}}, AdminOnly: true, PreScriptID: &pre, PostScriptID: &pre, ScriptTimeoutSeconds: 60})
	if err != nil {
		t.Fatal(err)
	}
	if d.PreScriptVersion != 1 || d.PostScriptVersion != 1 {
		t.Fatalf("versions not pinned: %+v", d.NewDeployment)
	}
	err = f.s.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		got, err := getDeployment(ctx, tx, d.DeploymentID)
		if err != nil {
			return err
		}
		if err := fillTicketScripts(ctx, tx, &got); err != nil {
			return err
		}
		if got.preScript == nil || got.preScript.Body != "Stop-Service Spooler" || got.preScript.TimeoutSeconds != 60 {
			t.Fatalf("pre script = %+v", got.preScript)
		}
		tk := protocol.PatchTicket{PreScript: got.preScript, PostScript: got.postScript}
		if _, err := shapeTicketForAgent(tk, false); !errors.Is(err, ErrForbidden) {
			t.Fatalf("an old agent must not get a ticket without its scripts: %v", err)
		}
		if out, err := shapeTicketForAgent(tk, true); err != nil || out.PreScript == nil {
			t.Fatalf("a lenient agent gets the scripts: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// The device reports the pre-script refusing: the install stops, and the
	// failure is not retried.
	f.exec(t, `update patch_deployments set state = 'active' where deployment_id = $1`, f.depID)
	f.setState(t, StateInstalling)
	req := f.report(StateFailed)
	req.Targets[0].Detail = "pre-install script exited 3"
	req.Targets[0].FailureClass = "pre_script"
	req.Targets[0].Scripts = []protocol.PatchScriptOutcome{{Phase: "pre", ScriptID: pre.String(), Version: 1, ExitCode: 3, Output: "spooler busy"}}
	if _, err := f.s.Sync(ctx, f.tenant, f.device, req); err != nil {
		t.Fatal(err)
	}
	dl, _ := f.s.ListDeadLetters(ctx, f.tenant)
	if len(dl) != 1 || dl[0].FailureClass != "pre_script" || len(dl[0].Scripts) != 1 || dl[0].Scripts[0].Output != "spooler busy" {
		t.Fatalf("dead letter = %+v", dl)
	}
}

// --- DB: diagnostics, wake, encryption ----------------------------------

// answer posts a device's result to the newest command of kind on device.
func (f *dlFixture) answer(t *testing.T, device uuid.UUID, kind string, result any, errMsg string) json.RawMessage {
	t.Helper()
	var id uuid.UUID
	var payload json.RawMessage
	f.scan(t, `select id, payload from device_commands where device_id = $1 and kind = $2 and completed_at is null
		order by created_at desc limit 1`, []any{device, kind}, &id, &payload)
	res := protocol.CommandResult{Error: errMsg}
	if result != nil {
		raw, _ := json.Marshal(result)
		res.Result = raw
	}
	if err := f.s.db.CompleteCommand(context.Background(), f.tenant, device, id, res.Result, res.Error); err != nil {
		t.Fatal(err)
	}
	if err := f.s.CommandAnswered(context.Background(), f.tenant, device, id, res); err != nil {
		t.Fatal(err)
	}
	return payload
}

func (f *dlFixture) payloadOf(t *testing.T, device uuid.UUID, kind string, v any) {
	t.Helper()
	var payload json.RawMessage
	f.scan(t, `select payload from device_commands where device_id = $1 and kind = $2 and completed_at is null
		order by created_at desc limit 1`, []any{device, kind}, &payload)
	if err := json.Unmarshal(payload, v); err != nil {
		t.Fatal(err)
	}
}

func TestDiagnosticsBundleIsSealedAndOpenedWithAReason(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	f.withSealer(t)
	ctx := context.Background()
	d, err := f.s.RequestDiagnostics(ctx, f.tenant, "user:ada@acme", f.device, f.depID, "install keeps failing")
	if err != nil {
		t.Fatal(err)
	}
	var p protocol.DiagnosticsPayload
	f.payloadOf(t, f.device, protocol.CommandKindPatchDiagnostics, &p)
	bundle := []byte("fake-tar-gz")
	sealed, err := protocol.SealTo(p.PublicKey, bundle)
	if err != nil {
		t.Fatal(err)
	}
	f.answer(t, f.device, protocol.CommandKindPatchDiagnostics, protocol.DiagnosticsResult{Sealed: sealed, Size: len(bundle)}, "")
	var stored []byte
	f.scan(t, `select bundle from patch_diagnostics where id = $1`, []any{d.ID}, &stored)
	if bytes.Contains(stored, bundle) {
		t.Fatal("the bundle must be stored sealed")
	}
	if _, _, err := f.s.OpenDiagnostics(ctx, f.tenant, "user:bob@acme", d.ID, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("opening needs a reason: %v", err)
	}
	plain, got, err := f.s.OpenDiagnostics(ctx, f.tenant, "user:bob@acme", d.ID, "reading the msiexec log")
	if err != nil || !bytes.Equal(plain, bundle) || got.State != "received" {
		t.Fatalf("open = %q %+v %v", plain, got, err)
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'patch.diagnostics_opened'`); n != 1 {
		t.Fatalf("open audits = %d", n)
	}
}

func TestWakeOnLANOnlyWakesTheWorkspacesOwnDeviceThroughANeighbour(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	if _, err := f.s.WakeDevice(ctx, f.tenant, "user:ada@acme", f.device, "night patching"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a device with no reported address cannot be woken: %v", err)
	}
	// The sleeping device reported its interface before it slept.
	if _, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{NICs: []protocol.PatchNIC{
		{MAC: "AA-BB-CC-DD-EE-01", CIDR: "10.1.2.33/24"}, {MAC: "not-a-mac", CIDR: "10.1.2.34/24"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.WakeDevice(ctx, f.tenant, "user:ada@acme", f.device, "night patching"); !errors.Is(err, ErrConflict) {
		t.Fatalf("with no awake neighbour: %v", err)
	}
	waker := uuid.New()
	f.exec(t, `insert into devices (id, tenant_id, machine_id, hostname, os, last_seen_at) values ($1, $2, $3, 'waker', 'linux', now())`,
		waker, f.tenant, "m-"+waker.String())
	if _, err := f.s.Sync(ctx, f.tenant, waker, SyncRequest{NICs: []protocol.PatchNIC{{MAC: "aa:bb:cc:dd:ee:02", CIDR: "10.1.2.40/24"}}}); err != nil {
		t.Fatal(err)
	}
	w, err := f.s.WakeDevice(ctx, f.tenant, "user:ada@acme", f.device, "night patching")
	if err != nil || w.WakerDevice != waker || len(w.MACs) != 1 || w.MACs[0] != "aa:bb:cc:dd:ee:01" || w.Broadcast != "10.1.2.255" {
		t.Fatalf("wake = %+v, %v", w, err)
	}
	var p protocol.WakeOnLANPayload
	f.payloadOf(t, waker, protocol.CommandKindWakeOnLAN, &p)
	if len(p.MACs) != 1 || p.MACs[0] != "aa:bb:cc:dd:ee:01" {
		t.Fatalf("payload = %+v", p)
	}
	f.answer(t, waker, protocol.CommandKindWakeOnLAN, protocol.WakeOnLANResult{Sent: 1}, "")
	list, _ := f.s.ListWakeRequests(ctx, f.tenant, &f.device)
	if len(list) != 1 || list[0].State != "done" {
		t.Fatalf("wakes = %+v", list)
	}
}

func TestNearestSourceIsRememberedPerSite(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	relay := uuid.NewString()
	if _, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{Source: &protocol.PatchSourceMeasure{
		Source: protocol.SourceRelay, Ref: relay, LatencyMS: 3, Kbps: 90000}}); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `update patch_endpoints set site = 'site' where endpoint_id = $1`, f.device.String())
	if _, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{Source: &protocol.PatchSourceMeasure{
		Source: protocol.SourceRelay, Ref: relay, LatencyMS: 3, Kbps: 90000}}); err != nil {
		t.Fatal(err)
	}
	// A slower measurement from elsewhere does not flip the site back.
	if _, err := f.s.Sync(ctx, f.tenant, f.device, SyncRequest{Source: &protocol.PatchSourceMeasure{
		Source: protocol.SourceVendor, LatencyMS: 80, Kbps: 4000}}); err != nil {
		t.Fatal(err)
	}
	srcs, err := f.s.ListSiteSources(ctx, f.tenant)
	if err != nil || len(srcs) != 1 || srcs[0].Source != "relay" || srcs[0].SourceRef != relay {
		t.Fatalf("site sources = %+v, %v", srcs, err)
	}
	err = f.s.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		site, pref := sitePreferredSource(ctx, tx, f.device)
		if site != "site" || pref != "relay:"+relay {
			t.Fatalf("grant hint = %q %q", site, pref)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestEncryptionEscrowRetrievalAndApprovedEnable(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	f.withSealer(t)
	ctx := context.Background()

	req, err := f.s.RequestEscrow(ctx, f.tenant, "user:ada@acme", f.device, "routine escrow")
	if err != nil {
		t.Fatal(err)
	}
	var p protocol.EncryptionPayload
	f.payloadOf(t, f.device, protocol.CommandKindEncryption, &p)
	if p.Step != protocol.EncryptionEscrow || len(p.PublicKey) != 32 {
		t.Fatalf("escrow payload = %+v", p)
	}
	secret := "111111-222222-333333-444444-555555-666666-777777-888888"
	raw, _ := json.Marshal([]protocol.EncryptionSecret{{Kind: "bitlocker", Volume: "C:", ProtectorID: "{AAA}", Secret: secret}})
	sealed, _ := protocol.SealTo(p.PublicKey, raw)
	f.answer(t, f.device, protocol.CommandKindEncryption, protocol.EncryptionResult{Platform: "windows",
		Volumes: []protocol.EncryptionVolume{{Volume: "C:", Method: "bitlocker", Encrypted: "on", Protectors: []string{"{AAA}"}}},
		Sealed:  sealed}, "")
	if n := f.count(t, `select count(*) from encryption_escrow where sealed_secret::text like '%' || $1 || '%'`, secret[:6]); n != 0 {
		t.Fatal("the recovery password must be stored sealed")
	}
	keys, err := f.s.ListEscrowedKeys(ctx, f.tenant, f.device)
	if err != nil || len(keys) != 1 || keys[0].ProtectorID != "{AAA}" || keys[0].Secret != "" {
		t.Fatalf("escrowed = %+v, %v", keys, err)
	}
	if _, err := f.s.ReadRecoveryKey(ctx, f.tenant, "user:bob@acme", f.device, keys[0].ID, ""); !errors.Is(err, ErrInvalid) {
		t.Fatal("reading a key needs a reason")
	}
	k, err := f.s.ReadRecoveryKey(ctx, f.tenant, "user:bob@acme", f.device, keys[0].ID, "user locked out at boot")
	if err != nil || k.Secret != secret {
		t.Fatalf("read = %+v, %v", k, err)
	}
	if n := f.count(t, `select count(*) from audit_log where action = 'encryption.recovery_key_read'`); n != 1 {
		t.Fatalf("read audits = %d", n)
	}
	if c, known, _ := f.s.DeviceEncryptionCompliant(ctx, f.tenant, f.device); !c || !known {
		t.Fatal("an encrypted device is compliant for DLP")
	}
	_ = req

	// Enforcement: an unencrypted Windows device, turned on after approval,
	// and only once the new recovery password is escrowed.
	if _, err := f.s.RequestEnable(ctx, f.tenant, "user:ada@acme", f.device, "policy requires it"); !errors.Is(err, ErrConflict) {
		t.Fatalf("enable without the policy = %v", err)
	}
	if _, err := f.s.SetEncryptionPolicy(ctx, f.tenant, "user:ada@acme", EncryptionPolicy{RequireEncryption: true, RemediateWindows: true}); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `update device_encryption_status set encrypted = 'off' where device_id = $1`, f.device)
	devs, _ := f.s.ListDeviceEncryption(ctx, f.tenant)
	if len(devs) != 1 || !devs[0].Gap {
		t.Fatalf("an unencrypted device under the policy has a gap: %+v", devs)
	}
	er, err := f.s.RequestEnable(ctx, f.tenant, "user:ada@acme", f.device, "policy requires it")
	if err != nil || er.State != "awaiting_approval" {
		t.Fatalf("enable request = %+v, %v", er, err)
	}
	if _, err := f.s.DecideEnable(ctx, f.tenant, "user:ada@acme", er.ID, true, "self"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("self-approval = %v", err)
	}
	if _, err := f.s.DecideEnable(ctx, f.tenant, "user:bob@acme", er.ID, true, "agreed"); err != nil {
		t.Fatal(err)
	}
	f.payloadOf(t, f.device, protocol.CommandKindEncryption, &p)
	if p.Step != protocol.EncryptionEnablePrepare {
		t.Fatalf("first step = %s", p.Step)
	}
	raw, _ = json.Marshal([]protocol.EncryptionSecret{{Kind: "bitlocker", Volume: "C:", ProtectorID: "{BBB}", Secret: "new-password"}})
	sealed, _ = protocol.SealTo(p.PublicKey, raw)
	f.answer(t, f.device, protocol.CommandKindEncryption, protocol.EncryptionResult{Platform: "windows", Sealed: sealed}, "")
	f.payloadOf(t, f.device, protocol.CommandKindEncryption, &p)
	if p.Step != protocol.EncryptionEnableStart || p.ProtectorID != "{BBB}" {
		t.Fatalf("second step = %+v", p)
	}
	f.answer(t, f.device, protocol.CommandKindEncryption, protocol.EncryptionResult{Platform: "windows", Started: true}, "")
	reqs, _ := f.s.ListEncryptionRequests(ctx, f.tenant)
	if len(reqs) < 1 || reqs[0].ID != er.ID || reqs[0].State != "done" {
		t.Fatalf("requests = %+v", reqs)
	}
}

// --- DB: self-service and dependencies ---------------------------------

func TestSelfServiceCatalogueAndDependencies(t *testing.T) {
	f := newDLFixture(t, newFS(t), "")
	f.seedDevice(t)
	ctx := context.Background()
	// The fixture's own deployment would cover the device; end it so a
	// self-service deployment is the only one.
	f.exec(t, `update patch_deployments set state = 'completed' where deployment_id = $1`, f.depID)

	app, err := f.s.PublishApp(ctx, f.tenant, "user:ada@acme", AppInput{PackageID: f.packageI, Name: "7-Zip", Category: "Utilities"})
	if err != nil {
		t.Fatal(err)
	}
	if cat, _ := f.s.DeviceCatalogue(ctx, f.tenant, f.device); len(cat) != 0 {
		t.Fatal("an unassigned app must not be offered")
	}
	if _, err := f.s.AssignApp(ctx, f.tenant, "user:ada@acme", app.ID, nil, "available"); err != nil {
		t.Fatal(err)
	}
	cat, err := f.s.DeviceCatalogue(ctx, f.tenant, f.device)
	if err != nil || len(cat) != 1 || cat[0].Name != "7-Zip" {
		t.Fatalf("catalogue = %+v, %v", cat, err)
	}
	r, err := f.s.RequestApp(ctx, f.tenant, f.device, app.ID, "ada", "")
	if err != nil || r.State != "deploying" || r.DeploymentID == "" {
		t.Fatalf("request without approval = %+v, %v", r, err)
	}
	d, _, err := f.s.GetDeployment(ctx, f.tenant, r.DeploymentID)
	if err != nil || d.State != "active" {
		t.Fatalf("self-service deployment = %+v, %v", d.State, err)
	}
	if _, err := f.s.RequestApp(ctx, f.tenant, f.device, app.ID, "ada", ""); !errors.Is(err, ErrConflict) {
		t.Fatalf("a second request while deploying = %v", err)
	}

	// With approval: waits, then an administrator decides.
	if _, err := f.s.PublishApp(ctx, f.tenant, "user:ada@acme", AppInput{PackageID: f.packageI, Name: "7-Zip", RequiresApproval: true}); err != nil {
		t.Fatal(err)
	}
	f.exec(t, `update patch_app_requests set state = 'failed'`)
	f.exec(t, `update patch_deployments set state = 'completed'`)
	r, err = f.s.RequestApp(ctx, f.tenant, f.device, app.ID, "ada", "for the archive work")
	if err != nil || r.State != "pending" {
		t.Fatalf("request needing approval = %+v, %v", r, err)
	}
	r, err = f.s.DecideAppRequest(ctx, f.tenant, "user:bob@acme", r.ID, true, "fine")
	if err != nil || r.State != "deploying" {
		t.Fatalf("approved = %+v, %v", r, err)
	}

	// Dependencies: B before A; a cycle is refused.
	other := "pkg-dep-" + uuid.NewString()[:6]
	f.exec(t, `insert into patch_packages (id, tenant_id, package_id, bundle_id, title, vendor, kind, version, kb,
			product_code, severity, release_date, applicability, file_name, size, sha256, source_url,
			vendor_signature, quarantine_path, state, state_at, created_at, supersedes, prerequisites)
		select $1, tenant_id, $2, bundle_id, 'Runtime', vendor, kind, version, 'KB2', product_code, severity, release_date,
			applicability, file_name, size, sha256, source_url, vendor_signature, quarantine_path, state, state_at, created_at,
			supersedes, prerequisites from patch_packages where package_id = $3`, store.NewID(), other, f.packageI)
	if err := f.s.SetDependencies(ctx, f.tenant, "user:ada@acme", f.packageI, []string{other}); err != nil {
		t.Fatal(err)
	}
	if err := f.s.SetDependencies(ctx, f.tenant, "user:ada@acme", other, []string{f.packageI}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a cycle must be refused: %v", err)
	}
	var missing string
	_ = f.s.db.InTenant(ctx, f.tenant, func(ctx context.Context, tx pgx.Tx) error {
		missing, err = missingDependencyTx(ctx, tx, f.device.String(), f.packageI)
		return err
	})
	if missing != other {
		t.Fatalf("missing dependency = %q, want %q", missing, other)
	}
}

func TestRuleHoldStopsApprovalAndVendorFilterNarrows(t *testing.T) {
	f := newLive(t)
	ctx := context.Background()
	dev := f.device(t, "pilot", store.RingInternal, "")
	f.sync(t, dev, "KB0000001")
	f.pkg(t, "ms", "KB5070001", "critical", "quarantined", liveNow.Add(-48*time.Hour))
	if _, err := f.s.CreateRule(ctx, f.tenant, "user:admin@example.test", RuleInput{Name: "Adobe only", Enabled: true,
		DelayHours: 1, RuleFilters: RuleFilters{Vendors: []string{"Adobe"}}}); err != nil {
		t.Fatal(err)
	}
	if out, err := f.s.ApplyRules(ctx, f.tenant); err != nil || len(out) != 0 {
		t.Fatalf("an Adobe rule touched a Microsoft patch: %+v %v", out, err)
	}
	if _, err := f.s.CreateRule(ctx, f.tenant, "user:admin@example.test", RuleInput{Name: "Microsoft", Enabled: true,
		DelayHours: 1, RuleFilters: RuleFilters{Vendors: []string{"microsoft"}}}); err != nil {
		t.Fatal(err)
	}
	h, err := f.s.CreateRuleHold(ctx, f.tenant, "user:admin@example.test", RuleHold{Vendor: "Microsoft", Reason: "known bad CU"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := f.s.ApplyRules(ctx, f.tenant)
	if err != nil || len(out) != 1 || out[0].Approved || !strings.HasPrefix(out[0].Note, "held:") {
		t.Fatalf("held = %+v %v", out, err)
	}
	if err := f.s.DeleteRuleHold(ctx, f.tenant, "user:admin@example.test", h.ID); err != nil {
		t.Fatal(err)
	}
	out, err = f.s.ApplyRules(ctx, f.tenant)
	if err != nil || len(out) != 1 || !out[0].Approved {
		t.Fatalf("after the hold is lifted = %+v %v", out, err)
	}
}
