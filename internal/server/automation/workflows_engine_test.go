package automation

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/storetest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The workflow engine against a real database, with fake executors that
// record what they were asked to do: the risk rule per level, idempotency
// through the unique keys, bounded targets, stop conditions, outcome
// verification, approvals and separation of duties, and schedules.

type fakeExec struct {
	mu       sync.Mutex
	targets  []Target
	fail     map[string]bool // Execute fails
	badCheck map[string]bool // Verify fails
	done     []string
	approver []*uuid.UUID
}

func (f *fakeExec) Targets(ctx context.Context, env ExecEnv) ([]Target, error) { return f.targets, nil }
func (f *fakeExec) Preview(env ExecEnv, t Target) string                       { return "would touch " + t.Label }
func (f *fakeExec) Execute(ctx context.Context, env ExecEnv, t Target) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.done = append(f.done, t.ID)
	f.approver = append(f.approver, env.ApprovedBy)
	if f.fail[t.ID] {
		return "", errors.New("the device did not answer")
	}
	return "done", nil
}
func (f *fakeExec) Verify(ctx context.Context, env ExecEnv, t Target) error {
	if f.badCheck[t.ID] {
		return errors.New("read back nothing")
	}
	return nil
}
func (f *fakeExec) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.done)
}

func targetsN(n int) []Target {
	out := make([]Target, n)
	for i := range out {
		out[i] = Target{ID: uuid.NewString(), Label: "laptop-" + string(rune('a'+i))}
	}
	return out
}

type fakeGate struct {
	mu   sync.Mutex
	asks []ApprovalAsk
	ids  []uuid.UUID
}

func (g *fakeGate) RequestApproval(ctx context.Context, tenantID uuid.UUID, ask ApprovalAsk) (uuid.UUID, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	id := uuid.New()
	g.asks = append(g.asks, ask)
	g.ids = append(g.ids, id)
	return id, nil
}

type wfFixture struct {
	t                         *testing.T
	ctx                       context.Context
	env                       *storetest.Env
	db                        *store.DB
	tenant                    store.Tenant
	author, approver, trigger WorkflowActor
	wf                        *Workflows
	exec                      *fakeExec
}

func newWFFixture(t *testing.T) *wfFixture {
	t.Helper()
	env := storetest.Start(t)
	ctx := context.Background()
	tenant := env.NewTenant(t, "wf-"+uuid.NewString()[:8])
	f := &wfFixture{t: t, ctx: ctx, env: env, db: env.DB, tenant: tenant, exec: &fakeExec{}}
	for _, who := range []*WorkflowActor{&f.author, &f.approver, &f.trigger} {
		u, err := env.DB.CreateUser(ctx, store.User{TenantID: tenant.ID, Email: uuid.NewString()[:8] + "@bank.example", Role: "admin"})
		if err != nil {
			t.Fatal(err)
		}
		*who = WorkflowActor{UserID: u.ID, Email: u.Email}
	}
	f.wf = NewWorkflows(WorkflowOptions{DB: env.DB, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	// Runs another package's tests left queued in a shared database are
	// worked (and, with no executors yet, refused) before this test's fakes
	// are connected, so they never count against this test.
	f.drain()
	for _, a := range Catalogue {
		f.wf.SetExecutor(a.Type, f.exec)
	}
	// The loop claims queued runs of every tenant; leave none for the next
	// test's engine to work with its own fakes.
	t.Cleanup(f.drain)
	return f
}

// save creates and enables a workflow from a definition.
func (f *wfFixture) save(def map[string]any) store.Workflow {
	f.t.Helper()
	raw, _ := json.Marshal(def)
	w, err := f.wf.Create(f.ctx, f.tenant.ID, f.author, "wf "+uuid.NewString()[:6], "", "", raw)
	if err != nil {
		f.t.Fatalf("create: %v", err)
	}
	if w, err = f.wf.SetEnabled(f.ctx, f.tenant.ID, f.author, w.ID, true); err != nil {
		f.t.Fatal(err)
	}
	return w
}

func (f *wfFixture) runs(w store.Workflow) []store.WorkflowRun {
	f.t.Helper()
	runs, err := f.db.ListWorkflowRuns(f.ctx, f.tenant.ID, &w.ID, 50)
	if err != nil {
		f.t.Fatal(err)
	}
	return runs
}

func (f *wfFixture) only(w store.Workflow) RunDetail {
	f.t.Helper()
	runs := f.runs(w)
	if len(runs) != 1 {
		f.t.Fatalf("%d runs, want 1", len(runs))
	}
	d, err := f.wf.Detail(f.ctx, f.tenant.ID, runs[0].ID)
	if err != nil {
		f.t.Fatal(err)
	}
	return d
}

func (f *wfFixture) drain() {
	for f.wf.ProcessDue(f.ctx) > 0 {
	}
}

func logText(d RunDetail) string {
	var b strings.Builder
	for _, l := range d.Logs {
		b.WriteString(l.Message + "\n")
	}
	return b.String()
}

func onDevices(action string, extra map[string]any, maxTargets int) map[string]any {
	params := map[string]any{"device_source": "list", "device_ids": []any{uuid.NewString()}}
	for k, v := range extra {
		params[k] = v
	}
	a := map[string]any{"type": action, "params": params}
	if maxTargets > 0 {
		a["max_targets"] = maxTargets
	}
	return a
}

func kevWorkflow(actions ...map[string]any) map[string]any {
	list := make([]any, len(actions))
	for i := range actions {
		list[i] = actions[i]
	}
	return map[string]any{"trigger": map[string]any{"type": TriggerVulnerabilityKEV}, "actions": list}
}

func diagnostics(maxTargets int) map[string]any {
	return onDevices(ActionCollectDiagnostics, nil, maxTargets)
}

func patchDeploy() map[string]any {
	return map[string]any{"type": ActionStartPatchDeploy, "params": map[string]any{
		"package_source": "trigger", "justification": "a known-exploited patch is missing"}}
}

func isolate(plan string) map[string]any {
	a := onDevices(ActionIsolateDevice, map[string]any{"duration_hours": 4, "reason": "contain an exfiltration in progress"}, 0)
	a["recovery_plan"] = plan
	return a
}

const plan = "Release the device from Devices > Isolation; the SOC lead owns it."

func TestAnEventRunsOnceHoweverOftenItIsDelivered(t *testing.T) {
	f := newWFFixture(t)
	f.exec.targets = targetsN(3)
	w := f.save(kevWorkflow(diagnostics(5)))

	fields := map[string]any{"package_id": "KB5031", "missing_devices": 4, "cves": []string{"CVE-2026-1"}}
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, fields)
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, fields)
	f.drain()
	d := f.only(w)
	if d.Run.Status != store.WorkflowRunSucceeded || f.exec.count() != 3 {
		t.Fatalf("status %s, %d executions; log:\n%s", d.Run.Status, f.exec.count(), logText(d))
	}
	if len(d.Targets) != 3 || !d.Targets[0].Verified {
		t.Errorf("targets %+v", d.Targets)
	}

	// Re-delivery inside the engine: the run is queued again from the
	// start. Every target's key is taken, so nothing runs twice.
	if err := f.db.SaveWorkflowRun(f.ctx, f.tenant.ID, d.Run.ID, store.WorkflowRunState{
		Status: store.WorkflowRunQueued, Steps: json.RawMessage(`[]`)}); err != nil {
		t.Fatal(err)
	}
	f.drain()
	if f.exec.count() != 3 {
		t.Fatalf("re-delivery executed again: %d", f.exec.count())
	}
	if !strings.Contains(logText(f.only(w)), "already done") {
		t.Error("the log does not say the targets were already done")
	}

	// A different event is a different run; conditions that do not hold
	// start nothing.
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, map[string]any{"package_id": "KB5032"})
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerPatchFailed, map[string]any{"package_id": "KB5033"})
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerApprovalDecided, map[string]any{"request_type": ApprovalRequestType})
	if n := len(f.runs(w)); n != 2 {
		t.Fatalf("%d runs, want 2", n)
	}
}

func TestConditionsDecideWhetherAnEventStartsARun(t *testing.T) {
	f := newWFFixture(t)
	f.exec.targets = targetsN(1)
	def := kevWorkflow(diagnostics(1))
	def["conditions"] = map[string]any{"match": "all", "rules": []any{
		map[string]any{"field": "missing_devices", "op": "gte", "value": 10},
	}}
	w := f.save(def)
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, map[string]any{"package_id": "a", "missing_devices": 3})
	if n := len(f.runs(w)); n != 0 {
		t.Fatalf("%d runs for an event below the condition", n)
	}
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, map[string]any{"package_id": "a", "missing_devices": 30})
	if n := len(f.runs(w)); n != 1 {
		t.Fatalf("%d runs, want 1", n)
	}
	// Switched off: nothing.
	if _, err := f.wf.SetEnabled(f.ctx, f.tenant.ID, f.author, w.ID, false); err != nil {
		t.Fatal(err)
	}
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, map[string]any{"package_id": "b", "missing_devices": 30})
	if n := len(f.runs(w)); n != 1 {
		t.Fatalf("a disabled workflow ran: %d runs", n)
	}
}

func TestWithoutAnApprovalEngineR3AndR4AreRefused(t *testing.T) {
	f := newWFFixture(t)
	f.exec.targets = targetsN(1)
	r3 := f.save(kevWorkflow(patchDeploy()))
	r4 := f.save(kevWorkflow(isolate(plan)))
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, map[string]any{"package_id": "KB1"})
	f.drain()
	for _, w := range []store.Workflow{r3, r4} {
		d := f.only(w)
		if d.Run.Status != store.WorkflowRunRefused || !strings.Contains(logText(d), "no approval engine") {
			t.Errorf("%s: status %s; log:\n%s", w.Current.Trigger, d.Run.Status, logText(d))
		}
	}
	if f.exec.count() != 0 {
		t.Fatalf("%d executions without approval; %s\n%s", f.exec.count(), logText(f.only(r3)), logText(f.only(r4)))
	}
}

func TestAnR3PreauthorisationIsNarrowAndNotTheAuthors(t *testing.T) {
	f := newWFFixture(t)
	f.exec.targets = targetsN(1)
	w := f.save(kevWorkflow(diagnostics(1), patchDeploy()))
	if _, err := f.wf.Preauthorise(f.ctx, f.tenant.ID, f.author, w.ID, 1, 1, 1, "the patch board agreed on 3 March"); !errors.Is(err, ErrSameAuthor) {
		t.Fatalf("the author pre-authorised: %v", err)
	}
	if _, err := f.wf.Preauthorise(f.ctx, f.tenant.ID, f.approver, w.ID, 1, 0, 1, "the patch board agreed on 3 March"); err == nil {
		t.Fatal("an R0 action was pre-authorised")
	}
	if _, err := f.wf.Preauthorise(f.ctx, f.tenant.ID, f.approver, w.ID, 1, 1, 51, "the patch board agreed on 3 March"); err == nil {
		t.Fatal("a pre-authorisation over the action's bound was accepted")
	}
	if _, err := f.wf.Preauthorise(f.ctx, f.tenant.ID, f.approver, w.ID, 1, 1, 1, "the patch board agreed on 3 March"); err != nil {
		t.Fatal(err)
	}
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, map[string]any{"package_id": "KB1"})
	f.drain()
	d := f.only(w)
	if d.Run.Status != store.WorkflowRunSucceeded || f.exec.count() != 2 {
		t.Fatalf("status %s, %d executions; log:\n%s", d.Run.Status, f.exec.count(), logText(d))
	}
	if d.Steps[1].Gate != GatePreauthorised {
		t.Errorf("gate %s", d.Steps[1].Gate)
	}

	// A new version carries no pre-authorisation.
	raw, _ := json.Marshal(kevWorkflow(diagnostics(1), patchDeploy()))
	if _, err := f.wf.Revise(f.ctx, f.tenant.ID, f.author, w.ID, 1, nil, nil, "", raw); err != nil {
		t.Fatal(err)
	}
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, map[string]any{"package_id": "KB2"})
	f.drain()
	runs := f.runs(w)
	if runs[0].Version != 2 || runs[0].Status != store.WorkflowRunRefused {
		t.Fatalf("v2 run: version %d status %s", runs[0].Version, runs[0].Status)
	}
}

func TestAnR4WaitsForAnApproverWhoIsNeitherAuthorNorTriggerer(t *testing.T) {
	f := newWFFixture(t)
	f.exec.targets = targetsN(1)
	gate := &fakeGate{}
	f.wf.SetGate(gate)
	w := f.save(kevWorkflow(diagnostics(1), isolate(plan)))

	start := func() store.WorkflowRun {
		run, err := f.wf.RunNow(f.ctx, f.tenant.ID, f.trigger, w.ID, map[string]any{"package_id": "KB1"})
		if err != nil {
			t.Fatal(err)
		}
		f.drain()
		got, _ := f.db.GetWorkflowRun(f.ctx, f.tenant.ID, run.ID)
		if got.Status != store.WorkflowRunWaitingApproval || got.ApprovalRequestID == nil {
			t.Fatalf("status %s", got.Status)
		}
		return got
	}

	run := start()
	ask := gate.asks[0]
	if ask.RequestType != ApprovalRequestType || ask.RiskLevel != "R4" || ask.RecoveryPlan != plan ||
		ask.RequestedBy != f.author.UserID || len(ask.ExcludeDeciders) != 2 ||
		ask.ExcludeDeciders[0] != f.author.UserID || ask.ExcludeDeciders[1] != f.trigger.UserID {
		t.Fatalf("ask %+v", ask)
	}
	if ask.Detail["target_count"] != 1 || ask.Detail["dry_run"] == nil {
		t.Errorf("detail %v", ask.Detail)
	}
	if f.exec.count() != 1 {
		t.Fatalf("%d executions before approval (only the R0 step should have run)", f.exec.count())
	}

	// The author's approval is no approval.
	if err := f.wf.OnApprovalDecided(f.ctx, f.tenant.ID, *run.ApprovalRequestID, true, f.author.UserID); err != nil {
		t.Fatal(err)
	}
	f.drain()
	got, _ := f.db.GetWorkflowRun(f.ctx, f.tenant.ID, run.ID)
	if got.Status != store.WorkflowRunRefused || f.exec.count() != 1 {
		t.Fatalf("author-approved: %s, %d executions", got.Status, f.exec.count())
	}

	// Nor the triggerer's.
	run = start()
	if err := f.wf.OnApprovalDecided(f.ctx, f.tenant.ID, *run.ApprovalRequestID, true, f.trigger.UserID); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.db.GetWorkflowRun(f.ctx, f.tenant.ID, run.ID); got.Status != store.WorkflowRunRefused {
		t.Fatalf("triggerer-approved: %s", got.Status)
	}

	// Rejected: stops.
	run = start()
	if err := f.wf.OnApprovalDecided(f.ctx, f.tenant.ID, *run.ApprovalRequestID, false, f.approver.UserID); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.db.GetWorkflowRun(f.ctx, f.tenant.ID, run.ID); got.Status != store.WorkflowRunRejected {
		t.Fatalf("rejected: %s", got.Status)
	}

	// A third person: the run resumes at the R4 step, and the executor is
	// told who approved it.
	run = start()
	before := f.exec.count()
	if err := f.wf.OnApprovalDecided(f.ctx, f.tenant.ID, *run.ApprovalRequestID, true, f.approver.UserID); err != nil {
		t.Fatal(err)
	}
	// A decision delivered twice changes nothing.
	if err := f.wf.OnApprovalDecided(f.ctx, f.tenant.ID, *run.ApprovalRequestID, false, f.approver.UserID); err != nil {
		t.Fatal(err)
	}
	f.drain()
	got, _ = f.db.GetWorkflowRun(f.ctx, f.tenant.ID, run.ID)
	if got.Status != store.WorkflowRunSucceeded || f.exec.count() != before+1 {
		t.Fatalf("approved: %s, %d executions", got.Status, f.exec.count()-before)
	}
	if a := f.exec.approver[len(f.exec.approver)-1]; a == nil || *a != f.approver.UserID {
		t.Errorf("the executor was told approver %v", a)
	}
	if err := f.wf.OnApprovalDecided(f.ctx, f.tenant.ID, uuid.New(), true, f.approver.UserID); !errors.Is(err, ErrNoWaitingRun) {
		t.Errorf("an unknown request: %v", err)
	}
}

func TestTargetsAreBounded(t *testing.T) {
	f := newWFFixture(t)
	f.exec.targets = targetsN(3)
	w := f.save(kevWorkflow(diagnostics(2)))
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, map[string]any{"package_id": "x"})
	f.drain()
	d := f.only(w)
	if d.Run.Status != store.WorkflowRunRefused || f.exec.count() != 0 || !strings.Contains(d.Run.StopReason, "bound of 2") {
		t.Fatalf("status %s reason %q, %d executions", d.Run.Status, d.Run.StopReason, f.exec.count())
	}
	// The dry run says so too, and writes nothing.
	p, err := f.wf.DryRun(f.ctx, f.tenant.ID, w.ID, 0, map[string]any{"package_id": "x"})
	if err != nil {
		t.Fatal(err)
	}
	if p.Steps[0].WithinBound || p.Steps[0].Gate != GateRefuse || p.Steps[0].TargetCount != 3 || len(p.Steps[0].Would) != 3 {
		t.Errorf("preview %+v", p.Steps[0])
	}
	if f.exec.count() != 0 || len(f.runs(w)) != 1 {
		t.Error("the dry run did something")
	}
}

func TestTheStopRuleEndsARun(t *testing.T) {
	f := newWFFixture(t)
	f.exec.targets = targetsN(6)
	f.exec.fail = map[string]bool{}
	for _, tg := range f.exec.targets {
		f.exec.fail[tg.ID] = true
	}
	def := kevWorkflow(diagnostics(10), diagnostics(10))
	def["stop"] = map[string]any{"max_failures": 2}
	w := f.save(def)
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, map[string]any{"package_id": "x"})
	f.drain()
	d := f.only(w)
	if d.Run.Status != store.WorkflowRunStopped || f.exec.count() != 3 || d.Run.Failures != 3 {
		t.Fatalf("status %s, %d executions, %d failures", d.Run.Status, f.exec.count(), d.Run.Failures)
	}
	if d.Steps[1].Status != stepPending {
		t.Errorf("the second action ran: %+v", d.Steps[1])
	}
}

func TestAFailedVerificationIsAFailure(t *testing.T) {
	f := newWFFixture(t)
	f.exec.targets = targetsN(2)
	f.exec.badCheck = map[string]bool{f.exec.targets[1].ID: true}
	w := f.save(kevWorkflow(diagnostics(5)))
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, map[string]any{"package_id": "x"})
	f.drain()
	d := f.only(w)
	if d.Run.Status != store.WorkflowRunPartial || d.Run.Failures != 1 {
		t.Fatalf("status %s failures %d", d.Run.Status, d.Run.Failures)
	}
	var failed store.WorkflowRunTarget
	for _, tg := range d.Targets {
		if tg.Status == "failed" {
			failed = tg
		}
	}
	if failed.Verified || !strings.Contains(failed.Detail, "verification failed") {
		t.Errorf("failed target %+v", failed)
	}
}

func TestAnInterruptedTargetIsReportedNotRepeated(t *testing.T) {
	f := newWFFixture(t)
	f.exec.targets = targetsN(1)
	w := f.save(kevWorkflow(diagnostics(1)))
	run, err := f.wf.RunNow(f.ctx, f.tenant.ID, f.trigger, w.ID, map[string]any{"package_id": "x"})
	if err != nil {
		t.Fatal(err)
	}
	// A pass claimed the target and died before recording the outcome.
	key := run.ID.String() + ":0:" + f.exec.targets[0].ID
	if ok, _, err := f.db.ClaimWorkflowTarget(f.ctx, f.tenant.ID, run.ID, 0, f.exec.targets[0].ID, "x", key); err != nil || !ok {
		t.Fatal(ok, err)
	}
	f.drain()
	d := f.only(w)
	if f.exec.count() != 0 || d.Run.Status != store.WorkflowRunFailed || !strings.Contains(logText(d), "not repeated") {
		t.Fatalf("status %s, %d executions; log:\n%s", d.Run.Status, f.exec.count(), logText(d))
	}
}

func TestSchedulesFireEachSlotOnce(t *testing.T) {
	f := newWFFixture(t)
	f.exec.targets = targetsN(1)
	w := f.save(map[string]any{
		"trigger": map[string]any{"type": TriggerSchedule, "cron": "* * * * *", "timezone": "Asia/Kolkata"},
		"actions": []any{diagnostics(1)},
	})
	now := time.Now().Add(3 * time.Minute)
	n := f.wf.EvaluateSchedules(f.ctx, now)
	if n < 2 || n > 4 {
		t.Fatalf("%d slots queued in the three minutes after the workflow was saved", n)
	}
	if again := f.wf.EvaluateSchedules(f.ctx, now); again != 0 {
		t.Fatalf("a second evaluation queued %d", again)
	}
	runs := f.runs(w)
	var fields map[string]any
	_ = json.Unmarshal(runs[0].Fields, &fields)
	if s, _ := fields["slot"].(string); !strings.HasSuffix(s, " Asia/Kolkata") {
		t.Errorf("slot %q", s)
	}
	// Disabled: no more slots.
	if _, err := f.wf.SetEnabled(f.ctx, f.tenant.ID, f.author, w.ID, false); err != nil {
		t.Fatal(err)
	}
	if n := f.wf.EvaluateSchedules(f.ctx, now.Add(2*time.Minute)); n != 0 {
		t.Fatalf("a disabled schedule queued %d", n)
	}
}

func TestVersionsAreImmutableAndRunsRecordTheirs(t *testing.T) {
	f := newWFFixture(t)
	f.exec.targets = targetsN(1)
	w := f.save(kevWorkflow(diagnostics(1)))
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, map[string]any{"package_id": "x"})
	raw, _ := json.Marshal(kevWorkflow(diagnostics(1), diagnostics(1)))
	if _, err := f.wf.Revise(f.ctx, f.tenant.ID, f.author, w.ID, 1, nil, nil, "two steps", raw); err != nil {
		t.Fatal(err)
	}
	if _, err := f.wf.Revise(f.ctx, f.tenant.ID, f.author, w.ID, 1, nil, nil, "stale", raw); !errors.Is(err, store.ErrWorkflowVersionStale) {
		t.Fatalf("a stale save: %v", err)
	}
	f.wf.Fire(f.ctx, f.tenant.ID, TriggerVulnerabilityKEV, map[string]any{"package_id": "x"})
	f.drain()
	runs := f.runs(w)
	if len(runs) != 2 || runs[0].Version != 2 || runs[1].Version != 1 {
		t.Fatalf("runs %+v", runs)
	}
	// The application role cannot rewrite a version.
	err := f.db.InTenant(f.ctx, f.tenant.ID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `update automation_workflow_versions set definition = '{}' where workflow_id = $1`, w.ID)
		return err
	})
	if err == nil {
		t.Fatal("a version was rewritten")
	}
}
