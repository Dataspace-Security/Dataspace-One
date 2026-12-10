package automation

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Workflows is the automation engine of PRD Part D item 18: scheduled and
// event-driven workflows of catalogue actions, each carrying a risk level
// the engine enforces.
//
// # How a run goes
//
// A run is created by an event (Fire), a schedule slot (the minute tick in
// Run) or a person (RunNow), queued under a run key that makes it happen
// once, and worked by the loop, one action at a time:
//
//  1. resolve the action's targets (read-only);
//  2. refuse the action if they exceed its bound or its level's hard cap;
//  3. apply the risk rule (Decide): R0-R2 run; R3 runs under a
//     pre-authorisation or an approval; R4 only under an approval from a
//     person who neither wrote the version nor triggered the run. With no
//     approval engine connected, anything that needs one is refused;
//  4. for each target, claim its idempotency key, act, then verify the
//     effect -- a failed verification is a failure;
//  5. stop the run when failures pass the workflow's stop rule.
//
// A run waiting on an approval keeps its place (next_step); OnApprovalDecided
// queues it again or ends it, and the loop picks it up.
type Workflows struct {
	db   *store.DB
	log  *slog.Logger
	now  func() time.Time
	wake chan struct{}

	// mu guards what main wires after the workers have started: the patch
	// control plane, and so the executors, comes up later than the incident
	// worker that fires events.
	mu        sync.RWMutex
	gate      ApprovalGate
	executors map[string]Executor
}

// ApprovalGate files an approval request for an R3/R4 action that has no pre-authorisation.
type ApprovalGate interface {
	RequestApproval(ctx context.Context, tenantID uuid.UUID, ask ApprovalAsk) (requestID uuid.UUID, err error)
}

// ApprovalAsk is what an approval request carries.
type ApprovalAsk struct {
	RequestType     string // always "automation_action"
	Title           string
	Detail          map[string]any // workflow id, version, run id, action, risk, target count, dry-run summary
	RiskLevel       string         // "R3" or "R4"
	RecoveryPlan    string         // required for R4
	RequestedBy     uuid.UUID      // the workflow version's author (scheduled/event runs have no person)
	ExcludeDeciders []uuid.UUID    // separation of duties: version author, run triggerer
}

// ApprovalRequestType is ApprovalAsk.RequestType.
const ApprovalRequestType = "automation_action"

// Target is one thing an action acts on.
type Target struct {
	ID    string `json:"id"`
	Label string `json:"label"`
}

// ExecEnv is what an executor is told about the action it is running.
type ExecEnv struct {
	TenantID     uuid.UUID
	WorkflowID   uuid.UUID
	WorkflowName string
	Version      store.WorkflowVersion
	RunID        uuid.UUID
	Index        int
	Action       Action
	Fields       map[string]any
	// ApprovedBy is the person who approved this action for this run (R3
	// or R4 under an approval), nil otherwise.
	ApprovedBy *uuid.UUID
	// DryRun is set while previewing; executors only read.
	DryRun bool
}

// Actor names the workflow in the records an action writes.
func (e ExecEnv) Actor() string {
	return fmt.Sprintf("system:workflow %s v%d", e.WorkflowName, e.Version.Version)
}

// Executor carries out one action type. Targets and Preview must have no
// side effects: they serve the dry run. Execute acts on one target; Verify
// then checks, by reading back, that the effect is there.
type Executor interface {
	Targets(ctx context.Context, env ExecEnv) ([]Target, error)
	Preview(env ExecEnv, t Target) string
	Execute(ctx context.Context, env ExecEnv, t Target) (detail string, err error)
	Verify(ctx context.Context, env ExecEnv, t Target) error
}

// WorkflowOptions assemble the engine. Only DB is required.
type WorkflowOptions struct {
	DB  *store.DB
	Log *slog.Logger
	Now func() time.Time
	// Gate files approvals; nil refuses everything that needs one.
	Gate ApprovalGate
	// Executors by action type; an action with none is refused.
	Executors map[string]Executor
}

// NewWorkflows builds the engine.
func NewWorkflows(o WorkflowOptions) *Workflows {
	if o.Log == nil {
		o.Log = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	ex := map[string]Executor{}
	for k, v := range o.Executors {
		ex[k] = v
	}
	return &Workflows{db: o.DB, log: o.Log, now: o.Now, gate: o.Gate, executors: ex, wake: make(chan struct{}, 1)}
}

// SetGate wires the approval engine. Call before serving.
func (w *Workflows) SetGate(g ApprovalGate) {
	if w != nil {
		w.mu.Lock()
		w.gate = g
		w.mu.Unlock()
	}
}

// SetExecutor replaces one action's executor (tests, and main wiring).
func (w *Workflows) SetExecutor(action string, e Executor) {
	if w != nil {
		w.mu.Lock()
		w.executors[action] = e
		w.mu.Unlock()
	}
}

// SetExecutors replaces every executor named in m.
func (w *Workflows) SetExecutors(m map[string]Executor) {
	for k, v := range m {
		w.SetExecutor(k, v)
	}
}

func (w *Workflows) executor(action string) Executor {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.executors[action]
}

func (w *Workflows) approvalGate() ApprovalGate {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.gate
}

// HasGate reports whether an approval engine is wired.
func (w *Workflows) HasGate() bool { return w != nil && w.approvalGate() != nil }

func (w *Workflows) poke() {
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// Errors the API maps to statuses.
var (
	ErrWorkflowInvalid  = errors.New("workflow: invalid")
	ErrConditionsNotMet = errors.New("workflow: the conditions do not hold for these fields")
	ErrNoWaitingRun     = errors.New("workflow: no run is waiting on that approval")
	ErrSameAuthor       = errors.New("workflow: the version's author cannot pre-authorise it")
)

func invalidWorkflow(err error) error { return fmt.Errorf("%w: %v", ErrWorkflowInvalid, err) }

// WorkflowActor is who is saving, enabling or running a workflow.
type WorkflowActor struct {
	UserID     uuid.UUID
	Email      string
	AuditExtra map[string]any
}

func (a WorkflowActor) audit(action string, detail map[string]any) store.AuditEntry {
	for k, v := range a.AuditExtra {
		detail[k] = v
	}
	body, _ := json.Marshal(detail)
	var id *uuid.UUID
	if a.UserID != uuid.Nil {
		u := a.UserID
		id = &u
	}
	return store.AuditEntry{ActorID: id, ActorEmail: a.Email, Action: action, TargetType: "workflow", Detail: body}
}

// --- Saving ---------------------------------------------------------------------

func (w *Workflows) scriptLookup(ctx context.Context, tenantID uuid.UUID) ScriptTierLookup {
	return func(id uuid.UUID, version int) (int, string, error) {
		sc, err := w.db.GetScript(ctx, tenantID, id)
		if err != nil {
			return 0, "", errors.New("no such script")
		}
		if sc.ArchivedAt != nil {
			return 0, "", errors.New("the script is archived")
		}
		if version == 0 || version == sc.CurrentVersion {
			return sc.CurrentVersion, sc.Current.Tier, nil
		}
		v, err := w.db.GetScriptVersion(ctx, tenantID, id, version)
		if err != nil {
			return 0, "", fmt.Errorf("the script has no version %d", version)
		}
		return v.Version, v.Tier, nil
	}
}

// Prepare validates a definition for a tenant and returns it normalised,
// as it would be saved.
func (w *Workflows) Prepare(ctx context.Context, tenantID uuid.UUID, raw json.RawMessage) (Definition, json.RawMessage, error) {
	def, err := ParseDefinition(raw, w.scriptLookup(ctx, tenantID))
	if err != nil {
		return Definition{}, nil, invalidWorkflow(err)
	}
	out, err := json.Marshal(def)
	if err != nil {
		return Definition{}, nil, err
	}
	return def, out, nil
}

func checkName(name, desc, note string) error {
	if n := utf8.RuneCountInString(name); n < 1 || n > 100 {
		return invalidWorkflow(errors.New("a name of 1 to 100 characters is required"))
	}
	if utf8.RuneCountInString(desc) > 1000 {
		return invalidWorkflow(errors.New("the description is longer than 1000 characters"))
	}
	if utf8.RuneCountInString(note) > 500 {
		return invalidWorkflow(errors.New("the note is longer than 500 characters"))
	}
	return nil
}

func riskSummary(def Definition) []map[string]any {
	out := make([]map[string]any, len(def.Actions))
	for i, a := range def.Actions {
		out[i] = map[string]any{"type": a.Type, "risk": string(a.Risk), "max_targets": a.MaxTargets}
	}
	return out
}

// Create saves a new workflow, switched off, as version 1.
func (w *Workflows) Create(ctx context.Context, tenantID uuid.UUID, actor WorkflowActor, name, desc, note string,
	raw json.RawMessage) (store.Workflow, error) {

	name, desc, note = strings.TrimSpace(name), strings.TrimSpace(desc), strings.TrimSpace(note)
	if err := checkName(name, desc, note); err != nil {
		return store.Workflow{}, err
	}
	def, body, err := w.Prepare(ctx, tenantID, raw)
	if err != nil {
		return store.Workflow{}, err
	}
	v := store.WorkflowVersion{Trigger: def.Trigger.Type, Definition: body, AuthorID: optUUID(actor.UserID),
		AuthorEmail: actor.Email, Note: note}
	return w.db.CreateWorkflow(ctx, tenantID, name, desc, v, actor.audit("workflow.create", map[string]any{
		"name": name, "version": 1, "trigger": def.Trigger.Type, "actions": riskSummary(def),
	}))
}

// Revise saves the next version. base is the version the editor started
// from. A new version carries no pre-authorisation.
func (w *Workflows) Revise(ctx context.Context, tenantID uuid.UUID, actor WorkflowActor, id uuid.UUID, base int,
	name, desc *string, note string, raw json.RawMessage) (store.Workflow, error) {

	cur, err := w.db.GetWorkflow(ctx, tenantID, id)
	if err != nil {
		return store.Workflow{}, err
	}
	n, d := cur.Name, cur.Description
	if name != nil {
		n = strings.TrimSpace(*name)
		name = &n
	}
	if desc != nil {
		d = strings.TrimSpace(*desc)
		desc = &d
	}
	note = strings.TrimSpace(note)
	if err := checkName(n, d, note); err != nil {
		return store.Workflow{}, err
	}
	def, body, err := w.Prepare(ctx, tenantID, raw)
	if err != nil {
		return store.Workflow{}, err
	}
	v := store.WorkflowVersion{Trigger: def.Trigger.Type, Definition: body, AuthorID: optUUID(actor.UserID),
		AuthorEmail: actor.Email, Note: note}
	return w.db.AddWorkflowVersion(ctx, tenantID, id, base, name, desc, v, actor.audit("workflow.version", map[string]any{
		"name": n, "version": base + 1, "trigger": def.Trigger.Type, "actions": riskSummary(def), "note": note,
	}))
}

// SetEnabled switches a workflow on or off.
func (w *Workflows) SetEnabled(ctx context.Context, tenantID uuid.UUID, actor WorkflowActor, id uuid.UUID, on bool) (store.Workflow, error) {
	cur, err := w.db.GetWorkflow(ctx, tenantID, id)
	if err != nil {
		return store.Workflow{}, err
	}
	action := "workflow.disable"
	if on {
		action = "workflow.enable"
	}
	return w.db.SetWorkflowEnabled(ctx, tenantID, id, on, actor.audit(action, map[string]any{
		"name": cur.Name, "version": cur.CurrentVersion,
	}))
}

// Delete removes a workflow and everything recorded under it but the audit
// trail. store.ErrWorkflowBusy while one of its runs is unfinished.
func (w *Workflows) Delete(ctx context.Context, tenantID uuid.UUID, actor WorkflowActor, id uuid.UUID) (store.Workflow, error) {
	cur, err := w.db.GetWorkflow(ctx, tenantID, id)
	if err != nil {
		return store.Workflow{}, err
	}
	return w.db.DeleteWorkflow(ctx, tenantID, id, actor.audit("workflow.delete", map[string]any{
		"name": cur.Name, "version": cur.CurrentVersion, "enabled": cur.Enabled,
	}))
}

// Definition reads a saved version's definition. A version row is trusted
// only so far: every action must still be in the catalogue.
func (w *Workflows) Definition(v store.WorkflowVersion) (Definition, error) {
	var def Definition
	if err := json.Unmarshal(v.Definition, &def); err != nil {
		return Definition{}, fmt.Errorf("version %d does not read: %w", v.Version, err)
	}
	for i, a := range def.Actions {
		spec, ok := ActionByType(a.Type)
		if !ok {
			return Definition{}, fmt.Errorf("action %d (%q) is not in the catalogue", i+1, a.Type)
		}
		if spec.Risk != "" && a.Risk != spec.Risk {
			return Definition{}, fmt.Errorf("action %d is saved as %s but the catalogue says %s", i+1, a.Risk, spec.Risk)
		}
	}
	return def, nil
}

// Preauthorise records that an R3 action of one version may run without a
// per-run approval, for up to maxTargets targets. The person giving it must
// not be the version's author.
func (w *Workflows) Preauthorise(ctx context.Context, tenantID uuid.UUID, actor WorkflowActor, id uuid.UUID,
	version, index, maxTargets int, reason string) (store.WorkflowPreauth, error) {

	v, err := w.db.GetWorkflowVersion(ctx, tenantID, id, version)
	if err != nil {
		return store.WorkflowPreauth{}, err
	}
	if actor.UserID == uuid.Nil || (v.AuthorID != nil && *v.AuthorID == actor.UserID) {
		return store.WorkflowPreauth{}, ErrSameAuthor
	}
	def, err := w.Definition(v)
	if err != nil {
		return store.WorkflowPreauth{}, err
	}
	if index < 0 || index >= len(def.Actions) {
		return store.WorkflowPreauth{}, invalidWorkflow(fmt.Errorf("version %d has no action %d", version, index+1))
	}
	a := def.Actions[index]
	if a.Risk != R3 {
		return store.WorkflowPreauth{}, invalidWorkflow(fmt.Errorf(
			"only R3 actions can be pre-authorised; action %d is %s", index+1, a.Risk))
	}
	limit := min(a.MaxTargets, HardCap(R3))
	if maxTargets < 1 || maxTargets > limit {
		return store.WorkflowPreauth{}, invalidWorkflow(fmt.Errorf("max_targets must be 1 to %d", limit))
	}
	reason = strings.TrimSpace(reason)
	if n := utf8.RuneCountInString(reason); n < minReason || n > maxReason {
		return store.WorkflowPreauth{}, invalidWorkflow(fmt.Errorf("a reason of %d to %d characters is required", minReason, maxReason))
	}
	return w.db.CreateWorkflowPreauth(ctx, tenantID, store.WorkflowPreauth{
		WorkflowID: id, Version: version, ActionIndex: index, Action: a.Type, MaxTargets: maxTargets,
		GrantedBy: actor.UserID, GrantedByEmail: actor.Email, Reason: reason,
	}, actor.audit("workflow.preauthorise", map[string]any{
		"version": version, "action_index": index, "action": a.Type, "risk": string(a.Risk),
		"max_targets": maxTargets, "reason": reason, "author": v.AuthorEmail,
	}))
}

func optUUID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}

// --- Triggering -----------------------------------------------------------------

// normaliseFields turns an event's fields into what they will read as once
// stored: JSON types (ids as strings, numbers as float64).
func normaliseFields(fields map[string]any) (map[string]any, json.RawMessage) {
	raw, err := json.Marshal(fields)
	if err != nil || len(fields) == 0 {
		return map[string]any{}, json.RawMessage(`{}`)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return map[string]any{}, json.RawMessage(`{}`)
	}
	return out, raw
}

// eventKey identifies one occurrence of a trigger: the caller's event_id
// when it gave one, else a digest of the fields (json.Marshal sorts map
// keys, so the same event always digests the same).
func eventKey(trigger string, fields map[string]any, raw json.RawMessage) string {
	if s, ok := fields[fieldEventID].(string); ok && s != "" && len(s) <= 120 {
		return s
	}
	sum := sha256.Sum256(append([]byte(trigger+"\x00"), raw...))
	return hex.EncodeToString(sum[:16])
}

func runKey(wf store.Workflow, trigger, key string) string {
	return fmt.Sprintf("%s:%d:%s:%s", wf.ID, wf.CurrentVersion, trigger, key)
}

// Fire starts every switched-on workflow of a tenant whose trigger this is
// and whose conditions hold for the fields. Event sources call it; it
// queues runs and returns, never waiting on an action, and it never fails
// its caller -- a workflow is not a reason for an incident not to open.
// The same event delivered twice starts each workflow once.
func (w *Workflows) Fire(ctx context.Context, tenantID uuid.UUID, trigger string, fields map[string]any) {
	if w == nil || w.db == nil || tenantID == uuid.Nil {
		return
	}
	if _, ok := TriggerByName(trigger); !ok || trigger == TriggerSchedule {
		w.log.Warn("workflow: fire with an unknown trigger", "trigger", trigger)
		return
	}
	// A workflow's own approvals do not start workflows: an approval_decided
	// workflow whose action needs an approval would otherwise feed itself.
	if trigger == TriggerApprovalDecided && fields["request_type"] == ApprovalRequestType {
		return
	}
	wfs, err := w.db.EnabledWorkflowsFor(ctx, tenantID, trigger)
	if err != nil {
		if ctx.Err() == nil {
			w.log.Warn("workflow: list for trigger", "trigger", trigger, "err", err)
		}
		return
	}
	if len(wfs) == 0 {
		return
	}
	norm, raw := normaliseFields(fields)
	key := eventKey(trigger, norm, raw)
	queued := 0
	for _, wf := range wfs {
		def, err := w.Definition(wf.Current)
		if err != nil {
			w.log.Warn("workflow: unreadable version", "workflow", wf.ID, "err", err)
			continue
		}
		if !def.Conditions.Eval(norm) {
			continue
		}
		if w.queue(ctx, tenantID, wf, trigger, runKey(wf, trigger, key), raw, nil, "") {
			queued++
		}
	}
	if queued > 0 {
		w.poke()
	}
}

func (w *Workflows) queue(ctx context.Context, tenantID uuid.UUID, wf store.Workflow, trigger, key string,
	fields json.RawMessage, by *uuid.UUID, byEmail string) bool {

	run, created, err := w.db.CreateWorkflowRun(ctx, tenantID, store.WorkflowRun{
		WorkflowID: wf.ID, Version: wf.CurrentVersion, RunKey: key, Trigger: trigger, Fields: fields,
		TriggeredBy: by, TriggeredByEmail: byEmail,
	})
	if err != nil {
		w.log.Warn("workflow: queue run", "workflow", wf.ID, "err", err)
		return false
	}
	if created {
		who := "the " + trigger + " trigger"
		if byEmail != "" {
			who = byEmail
		}
		w.logLine(ctx, tenantID, run.ID, nil, "info", fmt.Sprintf("queued by %s (version %d)", who, wf.CurrentVersion))
	}
	return created
}

// RunNow starts a workflow by hand with the fields given (sample event
// fields; a schedule needs none). The person is the run's triggerer, so
// they cannot approve its R4 actions. Conditions still apply.
func (w *Workflows) RunNow(ctx context.Context, tenantID uuid.UUID, actor WorkflowActor, id uuid.UUID,
	fields map[string]any) (store.WorkflowRun, error) {

	wf, err := w.db.GetWorkflow(ctx, tenantID, id)
	if err != nil {
		return store.WorkflowRun{}, err
	}
	def, err := w.Definition(wf.Current)
	if err != nil {
		return store.WorkflowRun{}, err
	}
	norm, raw := normaliseFields(fields)
	if !def.Conditions.Eval(norm) {
		return store.WorkflowRun{}, ErrConditionsNotMet
	}
	key := runKey(wf, TriggerManual, uuid.NewString())
	run, _, err := w.db.CreateWorkflowRun(ctx, tenantID, store.WorkflowRun{
		WorkflowID: wf.ID, Version: wf.CurrentVersion, RunKey: key, Trigger: wf.Trigger, Fields: raw,
		TriggeredBy: optUUID(actor.UserID), TriggeredByEmail: actor.Email,
	})
	if err != nil {
		return store.WorkflowRun{}, err
	}
	w.logLine(ctx, tenantID, run.ID, nil, "info", fmt.Sprintf("started by hand by %s (version %d)", actor.Email, wf.CurrentVersion))
	w.audit(ctx, tenantID, actor.audit("workflow.run_now", map[string]any{
		"name": wf.Name, "version": wf.CurrentVersion, "run_id": run.ID.String(),
	}), wf.ID)
	w.poke()
	return run, nil
}

// scheduleLookback is how far back the minute tick looks for slots, so a
// tick that runs late, or a replica that restarts, still fires a slot. The
// run key makes a slot seen by several ticks one run.
const scheduleLookback = 5 * time.Minute

// EvaluateSchedules queues a run for every slot of every switched-on
// scheduled workflow in the last few minutes. A slot before the workflow
// was switched on, or before its current version was saved, does not fire.
func (w *Workflows) EvaluateSchedules(ctx context.Context, now time.Time) int {
	if w == nil || w.db == nil {
		return 0
	}
	wfs, err := w.db.ScheduledWorkflows(ctx, TriggerSchedule)
	if err != nil {
		if ctx.Err() == nil {
			w.log.Warn("workflow: list schedules", "err", err)
		}
		return 0
	}
	queued := 0
	for _, wf := range wfs {
		def, err := w.Definition(wf.Current)
		if err != nil {
			continue
		}
		c, err := ParseCron(def.Trigger.Cron, def.Trigger.TimeZone)
		if err != nil {
			w.log.Warn("workflow: bad schedule", "workflow", wf.ID, "err", err)
			continue
		}
		from := now.Add(-scheduleLookback)
		if wf.EnabledAt != nil && wf.EnabledAt.After(from) {
			from = *wf.EnabledAt
		}
		if wf.Current.CreatedAt.After(from) {
			from = wf.Current.CreatedAt
		}
		for _, slot := range c.Slots(from, now) {
			fields := map[string]any{"slot": slot.Key}
			if !def.Conditions.Eval(fields) {
				continue
			}
			_, raw := normaliseFields(fields)
			if w.queue(ctx, wf.TenantID, wf, TriggerSchedule, runKey(wf, TriggerSchedule, slot.Key), raw, nil, "") {
				queued++
			}
		}
	}
	if queued > 0 {
		w.poke()
	}
	return queued
}

// --- The loop -------------------------------------------------------------------

// Loop tuning.
const (
	WorkflowPoll     = 10 * time.Second
	ScheduleInterval = time.Minute
	workflowLease    = 10 * time.Minute
	workflowBatch    = 10
)

// Run evaluates schedules each minute and works queued runs -- new ones and
// ones an approval released -- until ctx ends. Safe on every replica: runs
// are claimed with a lease, and run and target keys are unique.
func (w *Workflows) Run(ctx context.Context) {
	if w == nil || w.db == nil {
		return
	}
	poll := time.NewTicker(WorkflowPoll)
	defer poll.Stop()
	sched := time.NewTicker(ScheduleInterval)
	defer sched.Stop()
	w.EvaluateSchedules(ctx, w.now())
	for {
		for w.ProcessDue(ctx) == workflowBatch {
		}
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
		case <-w.wake:
		case <-sched.C:
			w.EvaluateSchedules(ctx, w.now())
		}
	}
}

// ProcessDue works one batch of queued runs and returns how many it claimed.
func (w *Workflows) ProcessDue(ctx context.Context) int {
	runs, err := w.db.ClaimWorkflowRuns(ctx, workflowLease, workflowBatch)
	if err != nil {
		if ctx.Err() == nil {
			w.log.Warn("workflow: claim runs", "err", err)
		}
		return 0
	}
	for _, r := range runs {
		if ctx.Err() != nil {
			break
		}
		if err := w.process(ctx, r); err != nil && ctx.Err() == nil {
			w.log.Warn("workflow: run", "run", r.ID, "err", err)
		}
	}
	return len(runs)
}

// StepState is one action's progress on a run, kept on the run row.
type StepState struct {
	Index      int    `json:"index"`
	Action     string `json:"action"`
	Risk       Risk   `json:"risk"`
	Status     string `json:"status"`
	Gate       Gate   `json:"gate,omitempty"`
	GateReason string `json:"gate_reason,omitempty"`
	Targets    int    `json:"targets"`
	Succeeded  int    `json:"succeeded"`
	Failed     int    `json:"failed"`
	Skipped    int    `json:"skipped"`
	// Approval: the request filed, and how it was decided.
	ApprovalRequestID *uuid.UUID `json:"approval_request_id,omitempty"`
	Decision          string     `json:"decision,omitempty"` // approved, rejected, refused_sod
	DecidedBy         *uuid.UUID `json:"decided_by,omitempty"`
	ApprovedTargets   int        `json:"approved_targets,omitempty"`
	Error             string     `json:"error,omitempty"`
}

// Step statuses.
const (
	stepPending   = "pending"
	stepWaiting   = "waiting_approval"
	stepSucceeded = "succeeded"
	stepPartial   = "partial"
	stepFailed    = "failed"
	stepRefused   = "refused"
	stepRejected  = "rejected"
	stepSkipped   = "skipped"
	stepStopped   = "stopped"
)

func decodeSteps(raw json.RawMessage, def Definition) []StepState {
	var steps []StepState
	_ = json.Unmarshal(raw, &steps)
	for len(steps) < len(def.Actions) {
		i := len(steps)
		steps = append(steps, StepState{Index: i, Action: def.Actions[i].Type, Risk: def.Actions[i].Risk, Status: stepPending})
	}
	return steps[:len(def.Actions)]
}

// runState is a run being worked.
type runState struct {
	run       store.WorkflowRun
	wf        store.Workflow
	version   store.WorkflowVersion
	def       Definition
	fields    map[string]any
	steps     []StepState
	attempted int
	failures  int
}

func (w *Workflows) logLine(ctx context.Context, tenantID, runID uuid.UUID, step *int, level, msg string) {
	if err := w.db.AppendWorkflowRunLog(context.WithoutCancel(ctx), tenantID, runID, step, level, msg); err != nil {
		w.log.Warn("workflow: run log", "run", runID, "err", err)
	}
	if level != "info" {
		w.log.Warn("workflow: "+msg, "tenant", tenantID, "run", runID)
	}
}

func (w *Workflows) audit(ctx context.Context, tenantID uuid.UUID, e store.AuditEntry, workflowID uuid.UUID) {
	e.TenantID = tenantID
	e.TargetType = "workflow"
	e.TargetID = workflowID.String()
	e.OccurredAt = w.now().UTC()
	if _, err := w.db.AppendAudit(context.WithoutCancel(ctx), e); err != nil {
		w.log.Warn("workflow: audit", "action", e.Action, "err", err)
	}
}

func (w *Workflows) save(ctx context.Context, rs *runState, status, stopReason string, next int, request *uuid.UUID, finished bool) error {
	steps, _ := json.Marshal(rs.steps)
	return w.db.SaveWorkflowRun(context.WithoutCancel(ctx), rs.run.TenantID, rs.run.ID, store.WorkflowRunState{
		Status: status, NextStep: next, Steps: steps, Attempted: rs.attempted, Failures: rs.failures,
		StopReason: stopReason, ApprovalRequestID: request, Finished: finished,
	})
}

// finish ends a run and writes its audit row.
func (w *Workflows) finish(ctx context.Context, rs *runState, status, reason string, next int) error {
	if err := w.save(ctx, rs, status, reason, next, rs.run.ApprovalRequestID, true); err != nil {
		return err
	}
	level := "info"
	if status != store.WorkflowRunSucceeded {
		level = "warn"
	}
	msg := fmt.Sprintf("run %s: %d of %d targets failed", status, rs.failures, rs.attempted)
	if reason != "" {
		msg += " (" + reason + ")"
	}
	w.logLine(ctx, rs.run.TenantID, rs.run.ID, nil, level, msg)
	summary := make([]map[string]any, len(rs.steps))
	for i, s := range rs.steps {
		summary[i] = map[string]any{"action": s.Action, "risk": string(s.Risk), "status": s.Status,
			"targets": s.Targets, "failed": s.Failed}
	}
	detail, _ := json.Marshal(map[string]any{
		"run_id": rs.run.ID.String(), "workflow": rs.wf.Name, "version": rs.run.Version, "trigger": rs.run.Trigger,
		"status": status, "reason": reason, "attempted": rs.attempted, "failures": rs.failures, "steps": summary,
	})
	result := ""
	if status == store.WorkflowRunFailed || status == store.WorkflowRunRefused || status == store.WorkflowRunStopped {
		result = "failed"
	}
	w.audit(ctx, rs.run.TenantID, store.AuditEntry{Action: "workflow.run", ActorEmail: "system:workflows",
		Detail: detail, Result: result}, rs.run.WorkflowID)
	return nil
}

// stopReason applies the run's stop rule; "" means carry on. endOfStep
// lets the ratio apply below the minimum number of attempts.
func stopReason(rule StopRule, attempted, failures int, endOfStep bool) string {
	if rule.MaxFailures > 0 && failures > rule.MaxFailures {
		return fmt.Sprintf("stopped: %d failures, more than the %d allowed", failures, rule.MaxFailures)
	}
	if rule.MaxFailureRatio > 0 && attempted > 0 && (attempted >= minAttemptsForStopRatio || endOfStep) &&
		float64(failures)/float64(attempted) > rule.MaxFailureRatio {
		return fmt.Sprintf("stopped: %d of %d targets failed, more than the %.0f%% allowed",
			failures, attempted, rule.MaxFailureRatio*100)
	}
	return ""
}

// runtimeCheck re-applies the catalogue to an action about to run: its
// type must still be listed, and a script's pinned version must still have
// the tier the risk was fixed from.
func (w *Workflows) runtimeCheck(ctx context.Context, tenantID uuid.UUID, a Action) error {
	spec, ok := ActionByType(a.Type)
	if !ok {
		return fmt.Errorf("%q is not in the action catalogue", a.Type)
	}
	if spec.Risk != "" {
		if a.Risk != spec.Risk {
			return fmt.Errorf("saved as %s, catalogue says %s", a.Risk, spec.Risk)
		}
		return nil
	}
	v, err := w.db.GetScriptVersion(ctx, tenantID, a.id("script_id"), a.integer("version"))
	if err != nil {
		return errors.New("the pinned script version is gone")
	}
	if ScriptTierRisk(v.Tier) != a.Risk {
		return fmt.Errorf("the script's tier is now %s (%s), not the %s it was saved with",
			v.Tier, ScriptTierRisk(v.Tier), a.Risk)
	}
	return nil
}

func (w *Workflows) load(ctx context.Context, run store.WorkflowRun) (*runState, error) {
	wf, err := w.db.GetWorkflow(ctx, run.TenantID, run.WorkflowID)
	if err != nil {
		return nil, err
	}
	v, err := w.db.GetWorkflowVersion(ctx, run.TenantID, run.WorkflowID, run.Version)
	if err != nil {
		return nil, err
	}
	rs := &runState{run: run, wf: wf, version: v, attempted: run.Attempted, failures: run.Failures, fields: map[string]any{}}
	_ = json.Unmarshal(run.Fields, &rs.fields)
	rs.def, err = w.Definition(v)
	if err != nil {
		return rs, err
	}
	rs.steps = decodeSteps(run.Steps, rs.def)
	return rs, nil
}

func (w *Workflows) env(rs *runState, i int) ExecEnv {
	return ExecEnv{TenantID: rs.run.TenantID, WorkflowID: rs.wf.ID, WorkflowName: rs.wf.Name, Version: rs.version,
		RunID: rs.run.ID, Index: i, Action: rs.def.Actions[i], Fields: rs.fields}
}

func (w *Workflows) preauthFor(ctx context.Context, rs *runState, i int) (store.WorkflowPreauth, bool) {
	ps, err := w.db.WorkflowPreauths(ctx, rs.run.TenantID, rs.run.WorkflowID, rs.run.Version)
	if err != nil {
		return store.WorkflowPreauth{}, false
	}
	for _, p := range ps {
		// Belt and braces: the API refuses an author's pre-authorisation,
		// and the engine does not honour one either.
		if p.ActionIndex == i && p.Action == rs.def.Actions[i].Type &&
			(rs.version.AuthorID == nil || *rs.version.AuthorID != p.GrantedBy) {
			return p, true
		}
	}
	return store.WorkflowPreauth{}, false
}

// process works one claimed run from its next step.
func (w *Workflows) process(ctx context.Context, run store.WorkflowRun) error {
	tenantID := run.TenantID
	rs, err := w.load(ctx, run)
	if err != nil {
		if rs == nil {
			return err
		}
		w.logLine(ctx, tenantID, run.ID, nil, "error", "the workflow version cannot run: "+err.Error())
		return w.finish(ctx, rs, store.WorkflowRunRefused, "the version cannot run", run.NextStep)
	}
	if err := w.save(ctx, rs, store.WorkflowRunRunning, "", run.NextStep, run.ApprovalRequestID, false); err != nil {
		return err
	}
	for i := run.NextStep; i < len(rs.def.Actions); i++ {
		if ctx.Err() != nil {
			// Shutting down: leave the run queued at this step; its lease
			// lapses and another pass picks it up.
			_ = w.save(ctx, rs, store.WorkflowRunQueued, "", i, nil, false)
			return ctx.Err()
		}
		idx := i
		step := &rs.steps[i]
		a := rs.def.Actions[i]
		logf := func(level, format string, args ...any) {
			w.logLine(ctx, tenantID, run.ID, &idx, level, fmt.Sprintf("action %d (%s, %s): ", idx+1, a.Type, a.Risk)+
				fmt.Sprintf(format, args...))
		}
		refuse := func(why string) error {
			step.Status, step.Error = stepRefused, why
			logf("error", "%s", why)
			return w.finish(ctx, rs, store.WorkflowRunRefused, fmt.Sprintf("action %d refused: %s", idx+1, why), idx)
		}
		if err := w.runtimeCheck(ctx, tenantID, a); err != nil {
			return refuse(err.Error())
		}
		exec := w.executor(a.Type)
		if exec == nil {
			return refuse("no executor is connected for this action on this server")
		}
		env := w.env(rs, i)
		targets, err := exec.Targets(ctx, env)
		if err != nil {
			step.Status, step.Error = stepFailed, err.Error()
			step.Failed++
			rs.attempted++
			rs.failures++
			logf("error", "could not resolve targets: %v", err)
			if why := stopReason(rs.def.Stop, rs.attempted, rs.failures, true); why != "" {
				return w.finish(ctx, rs, store.WorkflowRunStopped, why, idx+1)
			}
			continue
		}
		step.Targets = len(targets)
		if len(targets) == 0 {
			step.Status = stepSkipped
			logf("info", "nothing to act on")
			continue
		}
		if limit := min(a.MaxTargets, HardCap(a.Risk)); len(targets) > limit {
			return refuse(fmt.Sprintf("resolves to %d targets, more than its bound of %d", len(targets), limit))
		}
		in := GateInput{Risk: a.Risk, Targets: len(targets), HaveGate: w.HasGate(), RecoveryPlan: a.RecoveryPlan,
			Approved: step.Decision == "approved", ApprovedTargets: step.ApprovedTargets}
		if a.Risk == R3 {
			if p, ok := w.preauthFor(ctx, rs, i); ok {
				in.Preauth = p.MaxTargets
			}
		}
		gate, why := Decide(in)
		step.Gate, step.GateReason = gate, why
		switch gate {
		case GateRefuse:
			if !in.HaveGate {
				w.log.Warn("workflow: refusing an action that needs an approval: no approval engine is connected (fail closed)",
					"tenant", tenantID, "run", run.ID, "action", a.Type, "risk", a.Risk)
			}
			return refuse(why)
		case GateAskApproval:
			return w.askApproval(ctx, rs, i, exec, env, targets)
		}
		logf("info", "%s", why)
		if gate == GateApproved {
			env.ApprovedBy = step.DecidedBy
		}
		if stopped, err := w.runTargets(ctx, rs, i, exec, env, targets, logf); stopped || err != nil {
			return err
		}
	}
	status := store.WorkflowRunSucceeded
	switch {
	case rs.failures > 0 && rs.failures >= rs.attempted:
		status = store.WorkflowRunFailed
	case rs.failures > 0:
		status = store.WorkflowRunPartial
	}
	return w.finish(ctx, rs, status, "", len(rs.def.Actions))
}

// runTargets acts on each target under its idempotency key. stopped is set
// when the stop rule ended the run (which is then already finished).
func (w *Workflows) runTargets(ctx context.Context, rs *runState, i int, exec Executor, env ExecEnv, targets []Target,
	logf func(level, format string, args ...any)) (bool, error) {

	tenantID := rs.run.TenantID
	step := &rs.steps[i]
	for _, t := range targets {
		key := fmt.Sprintf("%s:%d:%s", rs.run.ID, i, t.ID)
		claimed, prior, err := w.db.ClaimWorkflowTarget(ctx, tenantID, rs.run.ID, i, t.ID, t.Label, key)
		if err != nil {
			return false, err
		}
		if !claimed {
			if prior == "running" {
				// Claimed by a pass that never finished it: it may or may not
				// have acted. Never repeat; report it.
				_ = w.db.FinishWorkflowTarget(ctx, tenantID, key, "failed",
					"interrupted before its outcome was recorded; not repeated", false)
				step.Failed++
				rs.attempted++
				rs.failures++
				logf("warn", "%s: interrupted earlier; not repeated", t.Label)
			} else {
				step.Skipped++
				logf("info", "%s: already done (%s); not repeated", t.Label, prior)
			}
			continue
		}
		detail, err := exec.Execute(ctx, env, t)
		verified := false
		if err == nil {
			if verr := exec.Verify(ctx, env, t); verr != nil {
				err = fmt.Errorf("verification failed: %w", verr)
			} else {
				verified = true
			}
		}
		rs.attempted++
		status := "succeeded"
		if err != nil {
			status, detail = "failed", err.Error()
			step.Failed++
			rs.failures++
			logf("error", "%s: %s", t.Label, detail)
		} else {
			step.Succeeded++
			logf("info", "%s: %s (verified)", t.Label, detail)
		}
		if ferr := w.db.FinishWorkflowTarget(context.WithoutCancel(ctx), tenantID, key, status, detail, verified); ferr != nil {
			return false, ferr
		}
		if why := stopReason(rs.def.Stop, rs.attempted, rs.failures, false); why != "" {
			step.Status = stepStopped
			return true, w.finish(ctx, rs, store.WorkflowRunStopped, why, i+1)
		}
	}
	switch {
	case step.Failed == 0:
		step.Status = stepSucceeded
	case step.Succeeded == 0 && step.Skipped == 0:
		step.Status = stepFailed
	default:
		step.Status = stepPartial
	}
	if why := stopReason(rs.def.Stop, rs.attempted, rs.failures, true); why != "" {
		return true, w.finish(ctx, rs, store.WorkflowRunStopped, why, i+1)
	}
	return false, w.save(ctx, rs, store.WorkflowRunRunning, "", i+1, rs.run.ApprovalRequestID, false)
}

func (w *Workflows) askApproval(ctx context.Context, rs *runState, i int, exec Executor, env ExecEnv, targets []Target) error {
	step := &rs.steps[i]
	a := rs.def.Actions[i]
	spec, _ := ActionByType(a.Type)
	exclude := []uuid.UUID{}
	var requestedBy uuid.UUID
	if rs.version.AuthorID != nil {
		requestedBy = *rs.version.AuthorID
		exclude = append(exclude, requestedBy)
	}
	if rs.run.TriggeredBy != nil && *rs.run.TriggeredBy != requestedBy {
		exclude = append(exclude, *rs.run.TriggeredBy)
	}
	preview := make([]string, 0, min(len(targets), 20))
	for _, t := range targets[:min(len(targets), 20)] {
		preview = append(preview, exec.Preview(env, t))
	}
	ask := ApprovalAsk{
		RequestType: ApprovalRequestType,
		Title:       fmt.Sprintf("Workflow %q wants to %s (%s) on %d target(s)", rs.wf.Name, strings.ToLower(spec.Label), a.Risk, len(targets)),
		Detail: map[string]any{
			"workflow_id": rs.wf.ID.String(), "workflow": rs.wf.Name, "version": rs.run.Version,
			"run_id": rs.run.ID.String(), "action_index": i, "action": a.Type, "risk": string(a.Risk),
			"target_count": len(targets), "max_targets": a.MaxTargets, "dry_run": preview,
			"trigger": rs.run.Trigger, "params": a.Params,
		},
		RiskLevel:       string(a.Risk),
		RecoveryPlan:    a.RecoveryPlan,
		RequestedBy:     requestedBy,
		ExcludeDeciders: exclude,
	}
	gate := w.approvalGate()
	if gate == nil {
		step.Status, step.Error = stepRefused, "no approval engine is connected"
		return w.finish(ctx, rs, store.WorkflowRunRefused, "no approval engine is connected (fail closed)", i)
	}
	reqID, err := gate.RequestApproval(ctx, rs.run.TenantID, ask)
	if err != nil || reqID == uuid.Nil {
		why := "the approval request could not be filed"
		if err != nil {
			why += ": " + err.Error()
		}
		step.Status, step.Error = stepRefused, why
		w.logLine(ctx, rs.run.TenantID, rs.run.ID, &i, "error", why)
		return w.finish(ctx, rs, store.WorkflowRunRefused, why, i)
	}
	step.Status, step.ApprovalRequestID = stepWaiting, &reqID
	step.ApprovedTargets = len(targets)
	w.logLine(ctx, rs.run.TenantID, rs.run.ID, &i, "info", fmt.Sprintf(
		"action %d (%s, %s): waiting on approval request %s for %d target(s)", i+1, a.Type, a.Risk, reqID, len(targets)))
	return w.save(ctx, rs, store.WorkflowRunWaitingApproval, "", i, &reqID, false)
}

// OnApprovalDecided resumes (approved) or stops (rejected) the run waiting
// on an approval request. An approval from the version's author, from the
// person who triggered the run, or from nobody, is not an approval: the
// run is refused, whatever the approval engine allowed. A decision for a
// run that is no longer waiting changes nothing.
func (w *Workflows) OnApprovalDecided(ctx context.Context, tenantID, requestID uuid.UUID, approved bool, decidedBy uuid.UUID) error {
	if w == nil || w.db == nil {
		return ErrNoWaitingRun
	}
	run, err := w.db.WorkflowRunByApproval(ctx, tenantID, requestID)
	if errors.Is(err, store.ErrWorkflowRunNotFound) {
		return ErrNoWaitingRun
	}
	if err != nil {
		return err
	}
	if run.Status != store.WorkflowRunWaitingApproval {
		return nil
	}
	rs, err := w.load(ctx, run)
	if err != nil {
		return err
	}
	i := run.NextStep
	if i < 0 || i >= len(rs.steps) {
		return fmt.Errorf("workflow: run %s waits on a step it does not have", run.ID)
	}
	step := &rs.steps[i]
	status, reason, level, msg := store.WorkflowRunQueued, "", "info", ""
	switch {
	case !approved:
		step.Status, step.Decision = stepRejected, "rejected"
		status, reason, level = store.WorkflowRunRejected, fmt.Sprintf("action %d was rejected", i+1), "warn"
		msg = "the approval was rejected; the run stops here"
	case decidedBy == uuid.Nil ||
		(rs.version.AuthorID != nil && *rs.version.AuthorID == decidedBy) ||
		(run.TriggeredBy != nil && *run.TriggeredBy == decidedBy):
		step.Status, step.Decision = stepRefused, "refused_sod"
		status, level = store.WorkflowRunRefused, "error"
		reason = "separation of duties: the approver wrote this version or triggered this run"
		msg = "approved by a person who may not approve it (" + reason + "); refused"
	default:
		step.Status, step.Decision = stepPending, "approved"
		msg = "approved; the run resumes"
	}
	if decidedBy != uuid.Nil {
		d := decidedBy
		step.DecidedBy = &d
	}
	steps, _ := json.Marshal(rs.steps)
	ok, err := w.db.ResumeWorkflowRun(ctx, tenantID, run.ID, requestID, status, steps, reason)
	if err != nil || !ok {
		return err
	}
	w.logLine(ctx, tenantID, run.ID, &i, level, fmt.Sprintf("action %d: %s", i+1, msg))
	detail, _ := json.Marshal(map[string]any{
		"run_id": run.ID.String(), "request_id": requestID.String(), "approved": approved,
		"decided_by": decidedBy.String(), "action_index": i, "outcome": status,
	})
	w.audit(ctx, tenantID, store.AuditEntry{Action: "workflow.approval_decided", ActorEmail: "system:workflows",
		Detail: detail}, run.WorkflowID)
	if status != store.WorkflowRunQueued {
		w.logLine(ctx, tenantID, run.ID, nil, "warn", "run "+status+": "+reason)
	}
	w.poke()
	return nil
}

// --- Dry run --------------------------------------------------------------------

// Preview is a dry run: what each action would do, without doing it.
type Preview struct {
	WorkflowID     uuid.UUID     `json:"workflow_id"`
	Version        int           `json:"version"`
	Trigger        string        `json:"trigger"`
	ConditionsHold bool          `json:"conditions_hold"`
	NextRun        *time.Time    `json:"next_run,omitempty"`
	Steps          []StepPreview `json:"steps"`
}

// StepPreview is one action's dry run.
type StepPreview struct {
	Index       int      `json:"index"`
	Action      string   `json:"action"`
	Label       string   `json:"label"`
	Risk        Risk     `json:"risk"`
	Gate        Gate     `json:"gate"`
	GateReason  string   `json:"gate_reason"`
	TargetCount int      `json:"target_count"`
	MaxTargets  int      `json:"max_targets"`
	HardCap     int      `json:"hard_cap"`
	WithinBound bool     `json:"within_bound"`
	Would       []Target `json:"would"`
	Error       string   `json:"error,omitempty"`
}

// DryRun resolves a version's actions against sample fields and says what
// would happen to each target, and which gate each action would meet. It
// writes nothing. version 0 is the current one.
func (w *Workflows) DryRun(ctx context.Context, tenantID, id uuid.UUID, version int, fields map[string]any) (Preview, error) {
	wf, err := w.db.GetWorkflow(ctx, tenantID, id)
	if err != nil {
		return Preview{}, err
	}
	v := wf.Current
	if version != 0 && version != wf.CurrentVersion {
		if v, err = w.db.GetWorkflowVersion(ctx, tenantID, id, version); err != nil {
			return Preview{}, err
		}
	}
	def, err := w.Definition(v)
	if err != nil {
		return Preview{}, err
	}
	norm, raw := normaliseFields(fields)
	out := Preview{WorkflowID: id, Version: v.Version, Trigger: v.Trigger, ConditionsHold: def.Conditions.Eval(norm)}
	if def.Trigger.Type == TriggerSchedule {
		if c, err := ParseCron(def.Trigger.Cron, def.Trigger.TimeZone); err == nil {
			if next := c.Next(w.now()); !next.IsZero() {
				out.NextRun = &next
			}
		}
	}
	rs := &runState{run: store.WorkflowRun{TenantID: tenantID, WorkflowID: id, Version: v.Version, Fields: raw},
		wf: wf, version: v, def: def, fields: norm}
	preauths, _ := w.db.WorkflowPreauths(ctx, tenantID, id, v.Version)
	for i, a := range def.Actions {
		spec, _ := ActionByType(a.Type)
		sp := StepPreview{Index: i, Action: a.Type, Label: spec.Label, Risk: a.Risk, MaxTargets: a.MaxTargets,
			HardCap: HardCap(a.Risk)}
		env := w.env(rs, i)
		env.DryRun = true
		exec := w.executor(a.Type)
		if err := w.runtimeCheck(ctx, tenantID, a); err != nil {
			sp.Gate, sp.Error = GateRefuse, err.Error()
		} else if exec == nil {
			sp.Gate, sp.Error = GateRefuse, "no executor is connected for this action on this server"
		} else if targets, err := exec.Targets(ctx, env); err != nil {
			sp.Error = err.Error()
		} else {
			sp.TargetCount = len(targets)
			sp.WithinBound = len(targets) <= min(a.MaxTargets, HardCap(a.Risk))
			for _, t := range targets[:min(len(targets), 50)] {
				sp.Would = append(sp.Would, Target{ID: t.ID, Label: exec.Preview(env, t)})
			}
			in := GateInput{Risk: a.Risk, Targets: len(targets), HaveGate: w.HasGate(), RecoveryPlan: a.RecoveryPlan}
			for _, p := range preauths {
				if p.ActionIndex == i && (v.AuthorID == nil || *v.AuthorID != p.GrantedBy) {
					in.Preauth = p.MaxTargets
				}
			}
			sp.Gate, sp.GateReason = Decide(in)
			if !sp.WithinBound {
				sp.Gate = GateRefuse
				sp.GateReason = fmt.Sprintf("resolves to %d targets, more than its bound of %d",
					len(targets), min(a.MaxTargets, HardCap(a.Risk)))
			}
		}
		out.Steps = append(out.Steps, sp)
	}
	return out, nil
}

// --- Reading runs ---------------------------------------------------------------

// RunDetail is a run with its steps, target claims and log.
type RunDetail struct {
	Run     store.WorkflowRun         `json:"run"`
	Steps   []StepState               `json:"steps"`
	Targets []store.WorkflowRunTarget `json:"targets"`
	Logs    []store.WorkflowRunLog    `json:"logs"`
}

// Detail reads one run.
func (w *Workflows) Detail(ctx context.Context, tenantID, runID uuid.UUID) (RunDetail, error) {
	run, err := w.db.GetWorkflowRun(ctx, tenantID, runID)
	if err != nil {
		return RunDetail{}, err
	}
	out := RunDetail{Run: run, Steps: []StepState{}}
	_ = json.Unmarshal(run.Steps, &out.Steps)
	if out.Targets, err = w.db.WorkflowRunTargets(ctx, tenantID, runID); err != nil {
		return RunDetail{}, err
	}
	if out.Logs, err = w.db.WorkflowRunLogs(ctx, tenantID, runID); err != nil {
		return RunDetail{}, err
	}
	if out.Targets == nil {
		out.Targets = []store.WorkflowRunTarget{}
	}
	if out.Logs == nil {
		out.Logs = []store.WorkflowRunLog{}
	}
	return out, nil
}
