package automation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/coverage"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/notify"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/scripts"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// The executors behind the catalogue. Each calls the code the console's
// own buttons call -- playbook notify and ticket steps, the script
// library's Start, the patch control plane's CreateDeployment and
// DeploymentAction, the isolation record and ops command -- so a workflow
// does exactly what a person would, recorded the same way, and nothing a
// person could not.

// ExecutorDeps are the services the executors act through. Any may be nil;
// an action whose service is missing fails with a clear message rather than
// being dropped.
type ExecutorDeps struct {
	Automation *Service
	Scripts    *scripts.Service
	Patch      *patchsvc.Service
	ITOps      *itops.Service
	// Wake nudges a device's command long-poll after a command is queued.
	Wake func(tenantID, deviceID uuid.UUID)
}

// DefaultExecutors builds an executor for every catalogue action.
func DefaultExecutors(d ExecutorDeps) map[string]Executor {
	db := (*store.DB)(nil)
	if d.Automation != nil {
		db = d.Automation.db
	}
	return map[string]Executor{
		ActionNotify:             notifyExec{d.Automation},
		ActionCreateTicket:       ticketExec{d.Automation},
		ActionAssign:             assignExec{d.Automation},
		ActionTag:                tagExec{d.Automation},
		ActionRunScript:          scriptExec{db: db, scripts: d.Scripts},
		ActionStartPatchDeploy:   patchDeployExec{patch: d.Patch},
		ActionIsolateDevice:      isolateExec{db: db, itops: d.ITOps, wake: d.Wake},
		ActionPauseRollout:       pauseExec{db: db, patch: d.Patch},
		ActionCollectDiagnostics: diagnosticsExec{db: db},
	}
}

func fieldString(fields map[string]any, name string) string {
	s, _ := fields[name].(string)
	return strings.TrimSpace(s)
}

// --- incident actions ---------------------------------------------------------

func incidentTarget(ctx context.Context, db *store.DB, env ExecEnv) ([]Target, error) {
	id, err := uuid.Parse(fieldString(env.Fields, "incident_id"))
	if err != nil {
		return nil, errors.New("the event names no incident")
	}
	inc, err := db.GetIncident(ctx, env.TenantID, id)
	if err != nil {
		return nil, errors.New("the incident no longer exists")
	}
	return []Target{{ID: inc.ID.String(), Label: fmt.Sprintf("incident %s (%s)", shortID(inc.ID), inc.Severity)}}, nil
}

func shortID(id uuid.UUID) string { return id.String()[:8] }

func needService(ok bool, what string) error {
	if !ok {
		return errors.New(what + " is not available on this server")
	}
	return nil
}

type notifyExec struct{ a *Service }

func (e notifyExec) Targets(ctx context.Context, env ExecEnv) ([]Target, error) {
	if err := needService(e.a != nil, "notification"); err != nil {
		return nil, err
	}
	route, err := e.a.db.GetNotificationRoute(ctx, env.TenantID, env.Action.id("route_id"))
	if err != nil {
		return nil, errors.New("the channel no longer exists")
	}
	return []Target{{ID: route.ID.String(), Label: "the " + route.Kind + " channel"}}, nil
}

func (e notifyExec) Preview(env ExecEnv, t Target) string { return "send a message to " + t.Label }

func (e notifyExec) Execute(ctx context.Context, env ExecEnv, t Target) (string, error) {
	if e.a.notifier == nil {
		return "", errors.New("notifications are not configured")
	}
	route, err := e.a.db.GetNotificationRoute(ctx, env.TenantID, env.Action.id("route_id"))
	if err != nil {
		return "", errors.New("the channel no longer exists")
	}
	if !route.Enabled {
		return "", errors.New("the channel is switched off")
	}
	body := env.Action.str("message")
	if body == "" {
		body = fmt.Sprintf("The workflow %q ran on %s.", env.WorkflowName, strings.ReplaceAll(env.Version.Trigger, "_", " "))
	}
	if err := e.a.notifier.DeliverRoute(ctx, route, notify.IncidentHigh, notify.Payload{
		Title: "Workflow: " + env.WorkflowName, Body: body, Link: "/automation/workflows",
	}); err != nil {
		return "", err
	}
	return "sent to " + t.Label, nil
}

// Verify reads the channel's health back: DeliverRoute records the outcome
// of every delivery on the route, so a failure it swallowed shows there.
func (e notifyExec) Verify(ctx context.Context, env ExecEnv, t Target) error {
	route, err := e.a.db.GetNotificationRoute(ctx, env.TenantID, env.Action.id("route_id"))
	if err != nil {
		return errors.New("the channel no longer exists")
	}
	if route.LastErrorAt != nil && (route.LastDeliveryAt == nil || route.LastErrorAt.After(*route.LastDeliveryAt)) {
		return errors.New("the channel reports its last delivery failed: " + route.LastError)
	}
	return nil
}

type ticketExec struct{ a *Service }

func (e ticketExec) Targets(ctx context.Context, env ExecEnv) ([]Target, error) {
	if err := needService(e.a != nil, "ticketing"); err != nil {
		return nil, err
	}
	return incidentTarget(ctx, e.a.db, env)
}

func (e ticketExec) Preview(env ExecEnv, t Target) string {
	return "open a record for " + t.Label + " in " + env.Action.str("destination")
}

func (e ticketExec) Execute(ctx context.Context, env ExecEnv, t Target) (string, error) {
	dest, err := e.a.db.TicketingDestinationByName(ctx, env.TenantID, env.Action.str("destination"))
	if err != nil {
		return "", fmt.Errorf("no ticketing destination named %q", env.Action.str("destination"))
	}
	if !dest.Enabled {
		return "", fmt.Errorf("the destination %s is switched off", dest.Name)
	}
	if e.a.allows != nil && !e.a.allows(ctx, env.TenantID) {
		return "", errors.New("ticketing is not on this workspace's plan")
	}
	incID, _ := uuid.Parse(t.ID)
	row, created, err := e.a.FileTicket(ctx, env.TenantID, incID, dest, SourcePlaybook, nil, env.Actor())
	if err != nil {
		return "", err
	}
	switch {
	case row.ExternalKey != "" && created:
		return "opened " + row.ExternalKey + " in " + dest.Name, nil
	case row.ExternalKey != "":
		return row.ExternalKey + " already open in " + dest.Name, nil
	}
	return "delivered to " + dest.Name, nil
}

// Verify: a native destination must now hold a record for the incident.
// A webhook destination keeps none, so a delivery without an error is the
// evidence there is.
func (e ticketExec) Verify(ctx context.Context, env ExecEnv, t Target) error {
	dest, err := e.a.db.TicketingDestinationByName(ctx, env.TenantID, env.Action.str("destination"))
	if err != nil {
		return err
	}
	incID, _ := uuid.Parse(t.ID)
	tickets, err := e.a.db.IncidentTicketsFor(ctx, env.TenantID, []uuid.UUID{incID})
	if err != nil {
		return err
	}
	for _, tk := range tickets[incID] {
		if tk.DestinationName == dest.Name && tk.State != "failed" {
			return nil
		}
	}
	if dest.Kind == "webhook" {
		return nil
	}
	return errors.New("no record for the incident in " + dest.Name)
}

type assignExec struct{ a *Service }

func (e assignExec) Targets(ctx context.Context, env ExecEnv) ([]Target, error) {
	if err := needService(e.a != nil, "incident assignment"); err != nil {
		return nil, err
	}
	return incidentTarget(ctx, e.a.db, env)
}

func (e assignExec) Preview(env ExecEnv, t Target) string {
	return "assign " + t.Label + " to member " + shortID(env.Action.id("user_id")) + " if nobody owns it"
}

func (e assignExec) Execute(ctx context.Context, env ExecEnv, t Target) (string, error) {
	who, err := e.member(ctx, env)
	if err != nil {
		return "", err
	}
	incID, _ := uuid.Parse(t.ID)
	inc, err := e.a.db.GetIncident(ctx, env.TenantID, incID)
	if err != nil {
		return "", err
	}
	if inc.AssignedTo != nil {
		if *inc.AssignedTo == who.ID {
			return "already assigned to " + who.Email, nil
		}
		// As a playbook does: a rule assigns an unowned incident, it does
		// not take one away from someone.
		return "left with " + inc.AssignedEmail + ", who already owns it", nil
	}
	if err := e.a.db.AssignIncident(ctx, env.TenantID, inc.ID, &who.ID); err != nil {
		return "", err
	}
	e.a.notifier.Emit(ctx, env.TenantID, notify.IncidentAssigned, notify.Payload{
		Title:     "Incident assigned to you",
		Body:      fmt.Sprintf("The workflow %q assigned you a %s-severity incident.", env.WorkflowName, inc.Severity),
		Link:      notify.IncidentLink(inc.ID),
		Recipient: &who.ID,
	})
	return "assigned to " + who.Email, nil
}

func (e assignExec) member(ctx context.Context, env ExecEnv) (store.Member, error) {
	members, err := e.a.db.ListMembers(ctx, env.TenantID, false)
	if err != nil {
		return store.Member{}, err
	}
	for _, m := range members {
		if m.ID == env.Action.id("user_id") && !m.Disabled {
			return m, nil
		}
	}
	return store.Member{}, errors.New("that member has been removed or disabled")
}

// Verify: the incident has an owner (the member, or the person who already
// had it, which the action deliberately leaves alone).
func (e assignExec) Verify(ctx context.Context, env ExecEnv, t Target) error {
	incID, _ := uuid.Parse(t.ID)
	inc, err := e.a.db.GetIncident(ctx, env.TenantID, incID)
	if err != nil {
		return err
	}
	if inc.AssignedTo == nil {
		return errors.New("the incident is still unassigned")
	}
	return nil
}

type tagExec struct{ a *Service }

func (e tagExec) Targets(ctx context.Context, env ExecEnv) ([]Target, error) {
	if err := needService(e.a != nil, "incident tagging"); err != nil {
		return nil, err
	}
	return incidentTarget(ctx, e.a.db, env)
}

func (e tagExec) Preview(env ExecEnv, t Target) string {
	return "tag " + t.Label + " " + env.Action.str("tag")
}

func (e tagExec) Execute(ctx context.Context, env ExecEnv, t Target) (string, error) {
	incID, _ := uuid.Parse(t.ID)
	if err := e.a.db.AddIncidentTagBySystem(ctx, env.TenantID, incID, env.Action.str("tag")); err != nil {
		return "", err
	}
	return "tagged " + env.Action.str("tag"), nil
}

func (e tagExec) Verify(ctx context.Context, env ExecEnv, t Target) error {
	incID, _ := uuid.Parse(t.ID)
	inc, err := e.a.db.GetIncident(ctx, env.TenantID, incID)
	if err != nil {
		return err
	}
	if !slices.Contains(inc.Tags, env.Action.str("tag")) {
		return errors.New("the tag is not on the incident")
	}
	return nil
}

// --- device actions ---------------------------------------------------------------

// deviceTargets resolves an action's devices: the event's device, the ones
// named, or the live devices of the groups named. Retired devices are left
// out.
func deviceTargets(ctx context.Context, db *store.DB, env ExecEnv) ([]Target, error) {
	if db == nil {
		return nil, errors.New("devices cannot be read on this server")
	}
	var ids, groups []uuid.UUID
	switch env.Action.str(paramDeviceSource) {
	case sourceTrigger:
		id, err := uuid.Parse(fieldString(env.Fields, "device_id"))
		if err != nil {
			return nil, errors.New("the event names no device")
		}
		ids = []uuid.UUID{id}
	case sourceList:
		ids = env.Action.ids(paramDeviceIDs)
	case sourceGroup:
		groups = env.Action.ids(paramGroupIDs)
	default:
		return nil, errors.New("the action does not say which devices")
	}
	devices, err := db.ScriptTargetDevices(ctx, env.TenantID, ids, groups)
	if err != nil {
		return nil, err
	}
	out := make([]Target, 0, len(devices))
	for _, d := range devices {
		if d.Retired {
			continue
		}
		label := d.Hostname
		if label == "" {
			label = "device " + shortID(d.ID)
		}
		out = append(out, Target{ID: d.ID.String(), Label: label})
	}
	return out, nil
}

type scriptExec struct {
	db      *store.DB
	scripts *scripts.Service
}

func (e scriptExec) Targets(ctx context.Context, env ExecEnv) ([]Target, error) {
	return deviceTargets(ctx, e.db, env)
}

func (e scriptExec) Preview(env ExecEnv, t Target) string {
	return fmt.Sprintf("run script %s v%d (%s tier) on %s", shortID(env.Action.id("script_id")),
		env.Action.integer("version"), env.Action.ScriptTier, t.Label)
}

// Execute starts the pinned script version on one device through the
// library's own Start, which signs the job and records the run. A high-tier
// script carries the approver as the second person, as a console run does.
func (e scriptExec) Execute(ctx context.Context, env ExecEnv, t Target) (string, error) {
	if e.scripts == nil || !e.scripts.Ready() {
		return "", errors.New("scripts cannot be signed on this server")
	}
	dev, _ := uuid.Parse(t.ID)
	req := scripts.RunRequest{
		ScriptID: env.Action.id("script_id"), Version: env.Action.integer("version"),
		DeviceIDs: []uuid.UUID{dev}, Reason: env.Action.str("reason"),
		Actor: scripts.Actor{UserID: env.Version.AuthorID, Email: env.Version.AuthorEmail,
			AuditExtra: map[string]any{"workflow_run": env.RunID.String(), "workflow": env.WorkflowName}},
		Source: "workflow", MaxDevices: 1,
	}
	if env.ApprovedBy != nil {
		req.ApprovedBy = &scripts.Actor{UserID: env.ApprovedBy}
	}
	run, err := e.scripts.Start(ctx, env.TenantID, req)
	if err != nil {
		return "", err
	}
	return "script run " + shortID(run.ID) + " queued", nil
}

// Verify: the device's signed job is queued (or already answered). What the
// script then does is the script run's own record.
func (e scriptExec) Verify(ctx context.Context, env ExecEnv, t Target) error {
	dev, _ := uuid.Parse(t.ID)
	sid := env.Action.id("script_id")
	runs, err := e.db.ListScriptRuns(ctx, env.TenantID, store.ScriptRunFilter{ScriptID: &sid, DeviceID: &dev, Limit: 5})
	if err != nil {
		return err
	}
	for _, r := range runs {
		if r.Source != "workflow" {
			continue
		}
		targets, err := e.db.ScriptRunTargets(ctx, env.TenantID, r.ID, &dev)
		if err != nil {
			return err
		}
		for _, t := range targets {
			if t.Outcome == store.ScriptOutcomeSkipped {
				return errors.New("the device was skipped: " + t.Error)
			}
			return nil
		}
	}
	return errors.New("no job was queued for the device")
}

type isolateExec struct {
	db    *store.DB
	itops *itops.Service
	wake  func(tenantID, deviceID uuid.UUID)
}

func (e isolateExec) Targets(ctx context.Context, env ExecEnv) ([]Target, error) {
	return deviceTargets(ctx, e.db, env)
}

func (e isolateExec) Preview(env ExecEnv, t Target) string {
	return fmt.Sprintf("isolate %s for %d hours", t.Label, env.Action.integer("duration_hours"))
}

// Execute records the isolation and pushes the ops document, as the
// console's Isolate button does, under the tenant's switch and its maximum.
// The approver is recorded as the requester: an R4 action has one.
func (e isolateExec) Execute(ctx context.Context, env ExecEnv, t Target) (string, error) {
	if e.db == nil || !e.itops.Ready() {
		return "", errors.New("isolation needs a key encryption key on this server")
	}
	if env.ApprovedBy == nil {
		return "", errors.New("isolation runs only under an approval")
	}
	c, err := e.db.GetTenantCapability(ctx, env.TenantID, protocol.CapabilityDeviceIsolation)
	if err != nil {
		return "", err
	}
	if !c.Enabled {
		return "", errors.New("device isolation is switched off for this workspace")
	}
	opts := itops.IsolationOptionsOf(c.Options)
	hours := env.Action.integer("duration_hours")
	if hours < 1 || hours > opts.MaxHours {
		return "", fmt.Errorf("the workspace allows isolation for 1 to %d hours, not %d", opts.MaxHours, hours)
	}
	allow, err := json.Marshal(opts.Allow)
	if err != nil {
		return "", err
	}
	dev, _ := uuid.Parse(t.ID)
	iso, err := e.db.CreateIsolation(ctx, env.TenantID, store.NewIsolation{
		DeviceID: dev, Reason: env.Action.str("reason") + " (workflow " + env.WorkflowName + ")",
		RequestedBy: *env.ApprovedBy,
		ExpiresAt:   time.Now().UTC().Add(time.Duration(hours) * time.Hour),
		Allow:       allow, AllowDNS: opts.AllowDNS,
	})
	if errors.Is(err, store.ErrAlreadyIsolated) {
		return "already isolated", nil
	}
	if err != nil {
		return "", err
	}
	if doc, err := e.itops.Document(ctx, env.TenantID, dev); err == nil {
		if payload, err := json.Marshal(doc); err == nil {
			if _, err := e.db.CreateCommand(ctx, env.TenantID, dev, protocol.CommandKindIsolate, payload, env.ApprovedBy); err == nil && e.wake != nil {
				e.wake(env.TenantID, dev)
			}
		}
	}
	e.itops.Notify(ctx, env.TenantID, notify.DeviceIsolated, notify.Payload{
		Title: "Isolating " + t.Label,
		Body: fmt.Sprintf("The workflow %q took %s off the network until %s: %s", env.WorkflowName, t.Label,
			iso.ExpiresAt.Format(time.RFC1123), env.Action.str("reason")),
		Link: "/devices",
	})
	return "isolated until " + iso.ExpiresAt.Format(time.RFC3339), nil
}

func (e isolateExec) Verify(ctx context.Context, env ExecEnv, t Target) error {
	dev, _ := uuid.Parse(t.ID)
	iso, err := e.db.OpenIsolation(ctx, env.TenantID, dev)
	if err != nil {
		return err
	}
	if iso == nil {
		return errors.New("no isolation is in force for the device")
	}
	return nil
}

type diagnosticsExec struct{ db *store.DB }

func (e diagnosticsExec) Targets(ctx context.Context, env ExecEnv) ([]Target, error) {
	return deviceTargets(ctx, e.db, env)
}

func (e diagnosticsExec) Preview(env ExecEnv, t Target) string {
	return "read the agent, health, coverage and isolation state of " + t.Label
}

// Execute reads what the server holds about the device -- agent version,
// last check-in, coverage gaps, isolation -- into the run's record. It
// asks the device for nothing: the agent has no diagnostics command yet
// (protocol.CommandKindQuery's comment), and R0 is read-only by definition.
func (e diagnosticsExec) Execute(ctx context.Context, env ExecEnv, t Target) (string, error) {
	dev, _ := uuid.Parse(t.ID)
	states, err := e.db.DeviceCoverageStates(ctx, env.TenantID, &dev)
	if err != nil {
		return "", err
	}
	if len(states) == 0 {
		return "", errors.New("the device has no coverage record")
	}
	d := states[0]
	settings, err := e.db.CoverageSettings(ctx, env.TenantID)
	if err != nil {
		return "", err
	}
	gaps := coverage.KindsOf(coverage.Actionable(coverage.Derive(d, time.Now(), coverage.OptionsFor(settings))))
	iso, err := e.db.OpenIsolation(ctx, env.TenantID, dev)
	if err != nil {
		return "", err
	}
	seen := "never"
	if d.LastSeenAt != nil {
		seen = d.LastSeenAt.UTC().Format(time.RFC3339)
	}
	parts := []string{
		"os " + strings.TrimSpace(d.OS+" "+d.OSVersion),
		"agent " + d.AgentVersion,
		"mode " + d.Mode,
		"last seen " + seen,
		fmt.Sprintf("bundle v%d, ring %d", d.BundleVersion, d.RolloutRing),
	}
	if len(gaps) == 0 {
		parts = append(parts, "no coverage gaps")
	} else {
		parts = append(parts, "coverage gaps: "+strings.Join(gaps, ", "))
	}
	if iso != nil {
		parts = append(parts, "isolated ("+iso.Status+") until "+iso.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return strings.Join(parts, "; "), nil
}

func (e diagnosticsExec) Verify(ctx context.Context, env ExecEnv, t Target) error {
	dev, _ := uuid.Parse(t.ID)
	if _, err := e.db.DeviceByID(ctx, env.TenantID, dev); err != nil {
		return errors.New("the device record could not be read back")
	}
	return nil
}

// --- patch and rollout actions -----------------------------------------------------

type patchDeployExec struct{ patch *patchsvc.Service }

func (e patchDeployExec) Targets(ctx context.Context, env ExecEnv) ([]Target, error) {
	pkg := env.Action.str("package_id")
	if env.Action.str("package_source") == sourceTrigger {
		pkg = fieldString(env.Fields, "package_id")
	}
	if pkg == "" {
		return nil, errors.New("the event names no patch package")
	}
	return []Target{{ID: pkg, Label: "patch " + pkg}}, nil
}

func (e patchDeployExec) Preview(env ExecEnv, t Target) string {
	return fmt.Sprintf("create a %s fleet-ring deployment of %s (the patch approval policy still applies)",
		env.Action.str("speed"), t.Label)
}

func (e patchDeployExec) deploymentName(env ExecEnv, pkg string) string {
	name := fmt.Sprintf("Workflow %s: %s (run %s)", env.WorkflowName, pkg, shortID(env.RunID))
	if len(name) > 200 {
		name = name[:200]
	}
	return name
}

func (e patchDeployExec) Execute(ctx context.Context, env ExecEnv, t Target) (string, error) {
	if e.patch == nil {
		return "", errors.New("the patch control plane is not configured on this server")
	}
	d, err := e.patch.CreateDeployment(ctx, env.TenantID, env.Actor(), patchsvc.NewDeployment{
		PackageID: t.ID, Name: e.deploymentName(env, t.ID), RingMode: patchsvc.RingModeFleet,
		Speed: env.Action.str("speed"), MaxFailurePct: 10, MaxRetries: 2,
		Justification: env.Action.str("justification"),
	})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("deployment %s created (%s)", d.DeploymentID, d.State), nil
}

func (e patchDeployExec) Verify(ctx context.Context, env ExecEnv, t Target) error {
	ds, err := e.patch.ListDeployments(ctx, env.TenantID)
	if err != nil {
		return err
	}
	want := e.deploymentName(env, t.ID)
	for _, d := range ds {
		if d.PackageID == t.ID && d.Name == want {
			return nil
		}
	}
	return errors.New("the deployment is not in the list")
}

type pauseExec struct {
	db    *store.DB
	patch *patchsvc.Service
}

func (e pauseExec) id(env ExecEnv) string {
	if env.Action.str("source") == sourceTrigger {
		return fieldString(env.Fields, "deployment_id")
	}
	return env.Action.str("id")
}

func (e pauseExec) Targets(ctx context.Context, env ExecEnv) ([]Target, error) {
	id := e.id(env)
	if id == "" {
		return nil, errors.New("the event names no deployment")
	}
	kind := env.Action.str("rollout_kind")
	label := "patch deployment " + id
	if kind == rolloutKindPolicy {
		label = "policy rollout " + id
	}
	return []Target{{ID: id, Label: label}}, nil
}

func (e pauseExec) Preview(env ExecEnv, t Target) string { return "pause " + t.Label }

func (e pauseExec) Execute(ctx context.Context, env ExecEnv, t Target) (string, error) {
	reason := env.Action.str("reason") + " (workflow " + env.WorkflowName + ")"
	if env.Action.str("rollout_kind") == rolloutKindPolicy {
		if e.db == nil {
			return "", errors.New("rollouts cannot be read on this server")
		}
		id, err := uuid.Parse(t.ID)
		if err != nil {
			return "", errors.New("not a rollout id")
		}
		if _, err := e.db.PauseRollout(ctx, env.TenantID, id, reason, time.Now()); err != nil {
			if errors.Is(err, store.ErrRolloutPaused) {
				return "already paused", nil
			}
			return "", err
		}
		return "paused", nil
	}
	if e.patch == nil {
		return "", errors.New("the patch control plane is not configured on this server")
	}
	d, err := e.patch.DeploymentAction(ctx, env.TenantID, env.Actor(), t.ID, "pause", reason)
	if err != nil {
		cur, _, gerr := e.patch.GetDeployment(ctx, env.TenantID, t.ID)
		if gerr == nil && cur.State == "paused" {
			return "already paused", nil
		}
		return "", err
	}
	return "paused (" + d.State + ")", nil
}

func (e pauseExec) Verify(ctx context.Context, env ExecEnv, t Target) error {
	if env.Action.str("rollout_kind") == rolloutKindPolicy {
		id, _ := uuid.Parse(t.ID)
		r, err := e.db.RolloutByID(ctx, env.TenantID, id)
		if err != nil {
			return err
		}
		if r.Status != store.RolloutStatusPaused {
			return fmt.Errorf("the rollout is %s, not paused", r.Status)
		}
		return nil
	}
	d, _, err := e.patch.GetDeployment(ctx, env.TenantID, t.ID)
	if err != nil {
		return err
	}
	if d.State != "paused" {
		return fmt.Errorf("the deployment is %s, not paused", d.State)
	}
	return nil
}
