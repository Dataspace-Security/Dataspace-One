// Package scripts is the server half of the script library: tenant scripts
// with risk tiers, the detect/fix contract, signed per-device delivery, the
// results devices send back, and the retention of their output.
//
// # Who may run what
//
// This package does not authorise. The console API (internal/server/api,
// scripts.go) checks the script.run capability and permission, a reason, and
// for a high-tier script a second person and step-up, and only then calls
// Start. Another server feature calling Start -- Phase 7 patching's detect
// and fix for third-party applications, say -- answers for its own
// authorisation and names itself in RunRequest.Source, which the run and its
// audit row carry.
//
// # The detect/fix contract
//
// A detect_fix script is a pair. Detect exits DetectCompliant (0) when the
// device is compliant and DetectNeedsFix (1) when it needs fixing, and changes
// nothing (the lint refuses a detect that it can see change something). Fix
// runs only where detect said 1, decided on the device so no round trip sits
// between them. A dry run sends detect alone -- the fix is not in the signed
// job at all -- and Summary reports how many devices would be fixed.
//
// # What a script may never do
//
// DSS ONE records policy events, not people. The library refuses a script
// that looks like it collects anything about employees (Rules, Lint), and the
// starter templates are read-only and change tier only.
package scripts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/pki"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Capability is the name of the tenant switch and the permission that let
// anyone run a script: switched on by an owner in Settings, Security
// controls, and granted through RBAC. One string, so both halves can be found
// by it.
const Capability = "script.run"

// Limits.
const (
	// MaxTargets bounds one run: the signing and the command rows happen in
	// one transaction.
	MaxTargets = 2000
	// DefaultLifetime is how long a signed job stays runnable for a device
	// that is offline when it is sent.
	DefaultLifetime = 24 * time.Hour
	// MinReasonLen and MaxReasonLen mirror 0114.
	MinReasonLen = 10
	MaxReasonLen = 500
)

// Errors a caller maps to statuses. ErrInvalid wraps every input refusal.
var (
	ErrNotConfigured = errors.New("scripts: this deployment has no key encryption key, so nothing can be signed")
	ErrInvalid       = errors.New("scripts: invalid")
	ErrNoTargets     = errors.New("scripts: no devices to run on")
	ErrDigest        = errors.New("scripts: the script changed since this run was approved")
	// ErrTargetsGrew is an approved run whose rings or groups now reach
	// more devices than were approved (RunRequest.MaxDevices).
	ErrTargetsGrew = errors.New("scripts: the run reaches more devices than were approved")
)

// LintError is a refusal the lint made: a prohibited pattern, a tier below the
// floor, or a detect that changes something. It wraps ErrInvalid.
type LintError struct {
	Msg  string
	Lint LintResult
}

func (e *LintError) Error() string { return e.Msg }
func (e *LintError) Unwrap() error { return ErrInvalid }

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
}

// KeySource is the tenant's bundle signing key: the key agents pin at
// enrolment. bundle.Service satisfies it.
type KeySource interface {
	EnsureSigningKey(ctx context.Context, tenantID uuid.UUID) (store.SigningKeyRecord, error)
}

// Notifier wakes a device's command long-poll; commands.PendingNotifier
// satisfies it. Optional: the commands service's own poll finds the rows
// within its interval anyway.
type Notifier interface {
	Notify(tenantID, deviceID uuid.UUID)
}

const cacheTTL = 5 * time.Minute

type cachedSigner struct {
	public  string
	key     *pki.SigningKey
	expires time.Time
}

// Service is the script library and its runs.
type Service struct {
	db     *store.DB
	sealer pki.Sealer
	keys   KeySource
	log    *slog.Logger
	now    func() time.Time
	notify Notifier

	mu      sync.Mutex
	signers map[uuid.UUID]cachedSigner
}

// New builds the service. log may be nil.
func New(db *store.DB, sealer pki.Sealer, keys KeySource, log *slog.Logger) *Service {
	if log == nil {
		log = slog.Default()
	}
	return &Service{db: db, sealer: sealer, keys: keys, log: log, now: time.Now, signers: map[uuid.UUID]cachedSigner{}}
}

// SetNotifier wires the device long-poll wake-up. Call before serving.
func (s *Service) SetNotifier(n Notifier) { s.notify = n }

// SetClock replaces the clock. Tests only.
func (s *Service) SetClock(now func() time.Time) { s.now = now }

// Ready reports whether the service can sign. The library can be read and
// edited without it; nothing can be run.
func (s *Service) Ready() bool { return s != nil && s.sealer != nil && s.keys != nil }

// DB exposes the store, for callers that read run history.
func (s *Service) DB() *store.DB { return s.db }

// Actor is who is acting, for the run record and the audit row. AuditExtra
// is merged into the audit detail (an elevation grant, a step-up).
type Actor struct {
	UserID     *uuid.UUID
	Email      string
	AuditExtra map[string]any
}

func (a Actor) audit(action, targetType string, detail map[string]any) store.AuditEntry {
	for k, v := range a.AuditExtra {
		detail[k] = v
	}
	body, _ := json.Marshal(detail)
	return store.AuditEntry{ActorID: a.UserID, ActorEmail: a.Email, Action: action, TargetType: targetType, Detail: body}
}

// --- The library -------------------------------------------------------------

// Draft is a script as written in the editor.
type Draft struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	Kind           string `json:"kind"`
	Shell          string `json:"shell"`
	Tier           string `json:"tier"`
	Body           string `json:"body"`
	FixBody        string `json:"fix_body"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	Note           string `json:"note"`
}

func (d *Draft) normalise() {
	d.Name = strings.TrimSpace(d.Name)
	d.Description = strings.TrimSpace(d.Description)
	d.Note = strings.TrimSpace(d.Note)
	d.Body = strings.ReplaceAll(d.Body, "\r\n", "\n")
	d.FixBody = strings.ReplaceAll(d.FixBody, "\r\n", "\n")
	if d.TimeoutSeconds == 0 {
		d.TimeoutSeconds = 300
	}
	if d.Kind == "" {
		d.Kind = store.ScriptKindSingle
	}
}

// Check validates a draft: its shape, then the lint. The lint result is
// returned whether or not the draft passes, so the editor can show it.
func Check(d Draft) (LintResult, error) {
	d.normalise()
	lint := Lint(d.Body, d.FixBody)
	switch {
	case utf8.RuneCountInString(d.Name) < 1 || utf8.RuneCountInString(d.Name) > 100:
		return lint, invalid("a name of 1 to 100 characters is required")
	case len(d.Description) > 1000:
		return lint, invalid("the description is longer than 1000 characters")
	case len(d.Note) > 500:
		return lint, invalid("the note is longer than 500 characters")
	case d.Kind != store.ScriptKindSingle && d.Kind != store.ScriptKindDetectFix:
		return lint, invalid("kind must be single or detect_fix")
	case !protocol.ValidShell(d.Shell):
		return lint, invalid("shell must be powershell, bash or zsh")
	case !protocol.ValidScriptTier(d.Tier):
		return lint, invalid("tier must be read_only, change or high")
	case strings.TrimSpace(d.Body) == "":
		return lint, invalid("the script is empty")
	case len(d.Body) > protocol.ScriptMaxBodyBytes || len(d.FixBody) > protocol.ScriptMaxBodyBytes:
		return lint, invalid("a script may be at most 64 KB")
	case !utf8.ValidString(d.Body) || !utf8.ValidString(d.FixBody):
		return lint, invalid("a script must be UTF-8 text")
	case d.TimeoutSeconds < 5 || d.TimeoutSeconds > 3600:
		return lint, invalid("the timeout must be between 5 seconds and an hour")
	case d.Kind == store.ScriptKindSingle && d.FixBody != "":
		return lint, invalid("a single script has no fix; make it a detect/fix pair")
	case d.Kind == store.ScriptKindDetectFix && strings.TrimSpace(d.FixBody) == "":
		return lint, invalid("a detect/fix pair needs a fix")
	}
	if len(lint.Prohibited) > 0 {
		f := lint.Prohibited[0]
		return lint, &LintError{Lint: lint, Msg: fmt.Sprintf(
			"DSS ONE records policy events, not people: line %d of the %s %s (%q). Scripts may not collect "+
				"anything about employees.", f.Line, partName(d.Kind, f.Part), f.Why, f.Match)}
	}
	if d.Kind == store.ScriptKindDetectFix {
		if raised := lint.DetectRaises(); len(raised) > 0 {
			f := raised[0]
			return lint, &LintError{Lint: lint, Msg: fmt.Sprintf(
				"detect must change nothing, because a dry run sends it alone: line %d %s (%q)", f.Line, f.Why, f.Match)}
		}
	}
	if protocol.ScriptTierRank(d.Tier) < protocol.ScriptTierRank(lint.Floor) {
		f := lint.Raised[0]
		for _, r := range lint.Raised {
			if r.Tier == lint.Floor {
				f = r
				break
			}
		}
		return lint, &LintError{Lint: lint, Msg: fmt.Sprintf(
			"this script needs at least the %s tier: line %d of the %s %s (%q)",
			TierLabel(lint.Floor), f.Line, partName(d.Kind, f.Part), f.Why, f.Match)}
	}
	return lint, nil
}

func partName(kind, part string) string {
	if part == "fix" {
		return "fix"
	}
	if kind == store.ScriptKindDetectFix {
		return "detect"
	}
	return "script"
}

// TierLabel is a tier's name in a sentence.
func TierLabel(t string) string {
	switch t {
	case protocol.ScriptTierReadOnly:
		return "read-only"
	case protocol.ScriptTierChange:
		return "change"
	case protocol.ScriptTierHigh:
		return "high"
	}
	return t
}

func versionOf(d Draft, actor Actor) store.ScriptVersion {
	return store.ScriptVersion{
		Shell: d.Shell, Tier: d.Tier, Body: d.Body, FixBody: d.FixBody, TimeoutSeconds: d.TimeoutSeconds,
		Digest: Digest(d.Shell, d.Tier, d.Body, d.FixBody, d.TimeoutSeconds), Note: d.Note,
		CreatedBy: actor.UserID, CreatedByEmail: actor.Email,
	}
}

// Create adds a script to the library. templateKey is the starter it came
// from, or the key another feature registers it under; empty otherwise.
func (s *Service) Create(ctx context.Context, tenantID uuid.UUID, actor Actor, d Draft, templateKey string) (store.Script, LintResult, error) {
	d.normalise()
	lint, err := Check(d)
	if err != nil {
		return store.Script{}, lint, err
	}
	v := versionOf(d, actor)
	sc, err := s.db.CreateScript(ctx, tenantID, store.Script{
		Name: d.Name, Description: d.Description, Kind: d.Kind, TemplateKey: templateKey, CreatedBy: actor.UserID,
	}, v, actor.audit("script.create", "script", map[string]any{
		"name": d.Name, "kind": d.Kind, "shell": d.Shell, "tier": d.Tier, "version": 1,
		"digest": v.Digest, "template": templateKey,
	}))
	return sc, lint, err
}

// Revise writes the next version of a script. base is the version the editor
// started from (store.ErrScriptVersionStale when another has been written
// since). The kind of a script does not change.
func (s *Service) Revise(ctx context.Context, tenantID uuid.UUID, actor Actor, scriptID uuid.UUID, base int, d Draft) (store.Script, LintResult, error) {
	cur, err := s.db.GetScript(ctx, tenantID, scriptID)
	if err != nil {
		return store.Script{}, LintResult{}, err
	}
	d.normalise()
	d.Kind = cur.Kind
	lint, err := Check(d)
	if err != nil {
		return store.Script{}, lint, err
	}
	v := versionOf(d, actor)
	name, desc := d.Name, d.Description
	sc, err := s.db.AddScriptVersion(ctx, tenantID, scriptID, base, &name, &desc, v,
		actor.audit("script.update", "script", map[string]any{
			"name": d.Name, "shell": d.Shell, "tier": d.Tier, "from_tier": cur.Current.Tier,
			"version": base + 1, "digest": v.Digest, "note": d.Note,
		}))
	return sc, lint, err
}

// Archive takes a script out of the library.
func (s *Service) Archive(ctx context.Context, tenantID uuid.UUID, actor Actor, scriptID uuid.UUID) error {
	cur, err := s.db.GetScript(ctx, tenantID, scriptID)
	if err != nil {
		return err
	}
	return s.db.ArchiveScript(ctx, tenantID, scriptID, actor.audit("script.archive", "script", map[string]any{
		"name": cur.Name, "version": cur.CurrentVersion,
	}))
}

// Restore brings an archived script back into the library, audited.
func (s *Service) Restore(ctx context.Context, tenantID uuid.UUID, actor Actor, scriptID uuid.UUID) error {
	cur, err := s.db.GetScript(ctx, tenantID, scriptID)
	if err != nil {
		return err
	}
	return s.db.RestoreScript(ctx, tenantID, scriptID, actor.audit("script.restore", "script", map[string]any{
		"name": cur.Name, "version": cur.CurrentVersion,
	}))
}

// Ensure makes sure the library holds d under key, for a server feature that
// brings its own scripts (a detect/fix pair for a third-party application):
// created if missing, revised if its content differs, left alone otherwise.
// What another feature runs is then a library entry an administrator can
// read, like any other.
func (s *Service) Ensure(ctx context.Context, tenantID uuid.UUID, actor Actor, key string, d Draft) (store.Script, error) {
	key = strings.TrimSpace(key)
	if key == "" || len(key) > 64 {
		return store.Script{}, invalid("a key of 1 to 64 characters is required")
	}
	d.normalise()
	cur, err := s.db.ScriptByTemplateKey(ctx, tenantID, key)
	if errors.Is(err, store.ErrScriptNotFound) {
		sc, _, err := s.Create(ctx, tenantID, actor, d, key)
		return sc, err
	}
	if err != nil {
		return store.Script{}, err
	}
	if cur.Current.Digest == Digest(d.Shell, d.Tier, d.Body, d.FixBody, d.TimeoutSeconds) &&
		cur.Name == d.Name && cur.Description == d.Description {
		return cur, nil
	}
	sc, _, err := s.Revise(ctx, tenantID, actor, cur.ID, cur.CurrentVersion, d)
	return sc, err
}

// --- Runs ----------------------------------------------------------------------

// RunRequest asks for a script to run on devices.
type RunRequest struct {
	ScriptID uuid.UUID
	// Version is the version to run; 0 means the current one.
	Version int
	// Mode is protocol.ScriptModeRun for a single script, ScriptModeDetectFix
	// or ScriptModeDryRun for a pair. Empty picks run or detect_fix by kind.
	Mode      string
	DeviceIDs []uuid.UUID
	GroupIDs  []uuid.UUID
	// Rings are rollout rings (store.Ring*), resolved to the live devices in
	// them when the run is planned -- for a run that waited for approval,
	// when it starts, not when it was asked for.
	Rings  []int16
	Reason string
	Actor  Actor
	// ApprovedBy and ChangeApprovalID are set when a second person approved
	// the run (a high-tier script).
	ApprovedBy       *Actor
	ChangeApprovalID *uuid.UUID
	// Digest, when set, must be the version's: what was approved is what
	// runs.
	Digest string
	// Source names who started it: "console", or the server feature.
	Source string
	// Lifetime is how long the signed jobs stay runnable; zero means
	// DefaultLifetime.
	Lifetime time.Duration
	// MaxDevices, when above zero, is how many devices a second person
	// approved the run for. Rings and groups are resolved again when the
	// run starts; if they now reach more devices than that, the run is
	// refused (ErrTargetsGrew) rather than sent wider than was approved.
	MaxDevices int
}

// Plan is a request resolved against the library and the fleet, before
// anything is signed: what the console shows when asking for a reason and,
// for a high tier, what the approval names.
type Plan struct {
	Script  store.Script
	Version store.ScriptVersion
	Mode    string
	// Tier is the bar this run has to clear: the version's tier, except for
	// a dry run, which sends only a detect the lint holds to read-only.
	Tier     string
	Devices  []store.ScriptTargetDevice
	Settings store.ScriptSettings
}

// Plan resolves a request without running it.
func (s *Service) Plan(ctx context.Context, tenantID uuid.UUID, req RunRequest) (Plan, error) {
	sc, err := s.db.GetScript(ctx, tenantID, req.ScriptID)
	if err != nil {
		return Plan{}, err
	}
	if sc.ArchivedAt != nil {
		return Plan{}, store.ErrScriptArchived
	}
	v := sc.Current
	if req.Version != 0 && req.Version != sc.CurrentVersion {
		if v, err = s.db.GetScriptVersion(ctx, tenantID, sc.ID, req.Version); err != nil {
			return Plan{}, err
		}
	}
	if req.Digest != "" && req.Digest != v.Digest {
		return Plan{}, ErrDigest
	}
	mode := req.Mode
	switch {
	case mode == "" && sc.Kind == store.ScriptKindSingle:
		mode = protocol.ScriptModeRun
	case mode == "" && sc.Kind == store.ScriptKindDetectFix:
		mode = protocol.ScriptModeDetectFix
	case sc.Kind == store.ScriptKindSingle && mode != protocol.ScriptModeRun:
		return Plan{}, invalid("a single script can only be run; a dry run needs a detect/fix pair")
	case sc.Kind == store.ScriptKindDetectFix && mode != protocol.ScriptModeDetectFix && mode != protocol.ScriptModeDryRun:
		return Plan{}, invalid("a detect/fix pair runs as detect_fix or dry_run")
	}
	tier := v.Tier
	if mode == protocol.ScriptModeDryRun {
		tier = protocol.ScriptTierReadOnly
	}
	if len(req.DeviceIDs) == 0 && len(req.GroupIDs) == 0 && len(req.Rings) == 0 {
		return Plan{}, ErrNoTargets
	}
	ids := req.DeviceIDs
	if len(req.Rings) > 0 {
		for _, r := range req.Rings {
			if r < 0 || r > store.MaxRing {
				return Plan{}, invalid("ring must be between 0 and %d", store.MaxRing)
			}
		}
		inRings, err := s.db.LiveDeviceIDsInRings(ctx, tenantID, req.Rings)
		if err != nil {
			return Plan{}, err
		}
		ids = append(append([]uuid.UUID{}, req.DeviceIDs...), inRings...)
	}
	devices, err := s.db.ScriptTargetDevices(ctx, tenantID, ids, req.GroupIDs)
	if err != nil {
		return Plan{}, err
	}
	if len(devices) == 0 {
		return Plan{}, ErrNoTargets
	}
	if len(devices) > MaxTargets {
		return Plan{}, invalid("a run may target at most %d devices; this one resolves to %d", MaxTargets, len(devices))
	}
	if req.MaxDevices > 0 && len(devices) > req.MaxDevices {
		return Plan{}, fmt.Errorf("%w: its targets now reach %d devices, more than the %d it was approved for; "+
			"nothing was sent. Ask for approval again for the larger run", ErrTargetsGrew, len(devices), req.MaxDevices)
	}
	settings, err := s.db.GetScriptSettings(ctx, tenantID)
	if err != nil {
		return Plan{}, err
	}
	return Plan{Script: sc, Version: v, Mode: mode, Tier: tier, Devices: devices, Settings: settings}, nil
}

// CheckReason validates a run's reason.
func CheckReason(reason string) (string, error) {
	reason = strings.TrimSpace(reason)
	n := utf8.RuneCountInString(reason)
	if n < MinReasonLen || n > MaxReasonLen {
		return "", invalid("a reason of %d to %d characters is required; it goes in the audit log", MinReasonLen, MaxReasonLen)
	}
	return reason, nil
}

// skipReason says why a device gets nothing, or "" when it gets the job.
func skipReason(d store.ScriptTargetDevice, shell string, settings store.ScriptSettings) string {
	windows := strings.Contains(strings.ToLower(d.OS), "windows")
	switch {
	case d.Retired:
		return "The device is retired."
	case d.UserMode && !settings.AllowUserInstalls:
		return "The agent on this device is a per-user install, and this workspace does not let per-user installs run scripts."
	case shell == protocol.ShellPowerShell && !windows:
		return "PowerShell scripts run on Windows devices only."
	case shell != protocol.ShellPowerShell && windows:
		return "bash and zsh scripts do not run on Windows devices."
	}
	return ""
}

// Start signs the job for every device the request resolves to, queues it,
// and records the run and its audit row in one transaction. The caller has
// authorised it.
func (s *Service) Start(ctx context.Context, tenantID uuid.UUID, req RunRequest) (store.ScriptRun, error) {
	if !s.Ready() {
		return store.ScriptRun{}, ErrNotConfigured
	}
	reason, err := CheckReason(req.Reason)
	if err != nil {
		return store.ScriptRun{}, err
	}
	plan, err := s.Plan(ctx, tenantID, req)
	if err != nil {
		return store.ScriptRun{}, err
	}
	signer, err := s.signer(ctx, tenantID)
	if err != nil {
		return store.ScriptRun{}, err
	}
	lifetime := req.Lifetime
	if lifetime <= 0 {
		lifetime = DefaultLifetime
	}
	if lifetime > protocol.ScriptMaxJobLifetime {
		lifetime = protocol.ScriptMaxJobLifetime
	}
	source := strings.TrimSpace(req.Source)
	if source == "" {
		source = "console"
	}
	now := s.now().UTC()
	run := store.ScriptRun{
		ID: store.NewID(), ScriptID: plan.Script.ID, Version: plan.Version.Version, ScriptName: plan.Script.Name,
		Kind: plan.Script.Kind, Shell: plan.Version.Shell, Tier: plan.Tier, Mode: plan.Mode, Reason: reason,
		TargetDeviceIDs: req.DeviceIDs, TargetGroupIDs: req.GroupIDs, TargetRings: req.Rings,
		RequestedBy: req.Actor.UserID, RequestedByEmail: req.Actor.Email,
		ChangeApprovalID: req.ChangeApprovalID, Source: source, CreatedAt: now, ExpiresAt: now.Add(lifetime),
	}
	if req.ApprovedBy != nil {
		run.ApprovedBy, run.ApprovedByEmail = req.ApprovedBy.UserID, req.ApprovedBy.Email
	}

	targets := make([]store.ScriptRunTarget, 0, len(plan.Devices))
	sent, skipped := 0, 0
	var sentIDs []string
	for _, d := range plan.Devices {
		t := store.ScriptRunTarget{RunID: run.ID, DeviceID: d.ID, Hostname: d.Hostname}
		if why := skipReason(d, plan.Version.Shell, plan.Settings); why != "" {
			t.Outcome, t.Error = store.ScriptOutcomeSkipped, why
			skipped++
			targets = append(targets, t)
			continue
		}
		job := protocol.ScriptJob{
			TenantID: tenantID.String(), DeviceID: d.ID.String(), RunID: run.ID.String(),
			ScriptID: plan.Script.ID.String(), Version: plan.Version.Version, Name: plan.Script.Name,
			Shell: plan.Version.Shell, Tier: plan.Version.Tier, Mode: plan.Mode, Body: plan.Version.Body,
			TimeoutSeconds: plan.Version.TimeoutSeconds, AllowUserInstall: plan.Settings.AllowUserInstalls,
			IssuedAt: now, ExpiresAt: run.ExpiresAt,
		}
		if plan.Mode == protocol.ScriptModeDetectFix {
			job.FixBody = plan.Version.FixBody
		}
		signed, err := protocol.SignScriptJob(job, signer.Sign)
		if err != nil {
			return store.ScriptRun{}, err
		}
		payload, err := json.Marshal(signed)
		if err != nil {
			return store.ScriptRun{}, err
		}
		t.Outcome, t.Payload = store.ScriptOutcomeQueued, payload
		sent++
		if len(sentIDs) < 50 {
			sentIDs = append(sentIDs, d.ID.String())
		}
		targets = append(targets, t)
	}

	action := "script.run"
	if plan.Mode == protocol.ScriptModeDryRun {
		action = "script.dry_run"
	}
	detail := map[string]any{
		"script_id": plan.Script.ID.String(), "script_name": plan.Script.Name, "version": plan.Version.Version,
		"digest": plan.Version.Digest, "tier": plan.Tier, "mode": plan.Mode, "shell": plan.Version.Shell,
		"reason": reason, "devices": sent, "skipped": skipped, "device_ids": sentIDs,
		"group_ids": req.GroupIDs, "source": source, "expires_at": run.ExpiresAt,
	}
	if len(req.Rings) > 0 {
		detail["rings"] = req.Rings
	}
	if req.ApprovedBy != nil {
		detail["approved_by"] = req.ApprovedBy.Email
	}
	if req.ChangeApprovalID != nil {
		detail["change_approval"] = req.ChangeApprovalID.String()
	}
	out, err := s.db.CreateScriptRun(ctx, tenantID, run, targets, protocol.CommandKindScript,
		req.Actor.audit(action, "script_run", detail))
	if err != nil {
		return store.ScriptRun{}, err
	}
	if s.notify != nil {
		for _, t := range targets {
			if t.Payload != nil {
				s.notify.Notify(tenantID, t.DeviceID)
			}
		}
	}
	return out, nil
}

// DryRun sends detect alone to the devices a request resolves to.
func (s *Service) DryRun(ctx context.Context, tenantID uuid.UUID, req RunRequest) (store.ScriptRun, error) {
	req.Mode = protocol.ScriptModeDryRun
	return s.Start(ctx, tenantID, req)
}

// Summary is a run's progress, in the detect/fix contract's terms.
type Summary struct {
	Run store.ScriptRun `json:"run"`
	// Pending have not answered yet.
	Pending int `json:"pending"`
	// Compliant: detect exited 0. WouldFix: a dry run's detect exited 1.
	// Fixed: fix ran and exited 0. Succeeded: a single script exited 0.
	Compliant int `json:"compliant"`
	WouldFix  int `json:"would_fix"`
	Fixed     int `json:"fixed"`
	Succeeded int `json:"succeeded"`
	// Failed covers every step that did not finish as it should: a script
	// or fix that exited non-zero, a detect that answered neither 0 nor 1,
	// a timeout, a refusal or an expiry.
	Failed  int `json:"failed"`
	Skipped int `json:"skipped"`
	// Done is set once no device is pending.
	Done bool `json:"done"`
}

// SummaryOf counts a run's targets.
func SummaryOf(run store.ScriptRun) Summary {
	out := Summary{Run: run}
	for outcome, n := range run.Counts {
		switch outcome {
		case store.ScriptOutcomeQueued:
			out.Pending += n
		case store.ScriptOutcomeCompliant:
			out.Compliant += n
		case store.ScriptOutcomeWouldFix:
			out.WouldFix += n
		case store.ScriptOutcomeFixed:
			out.Fixed += n
		case store.ScriptOutcomeOK:
			out.Succeeded += n
		case store.ScriptOutcomeSkipped:
			out.Skipped += n
		default:
			out.Failed += n
		}
	}
	out.Done = out.Pending == 0
	return out
}

// Summary reads a run's progress.
func (s *Service) Summary(ctx context.Context, tenantID, runID uuid.UUID) (Summary, error) {
	run, err := s.db.GetScriptRun(ctx, tenantID, runID)
	if err != nil {
		return Summary{}, err
	}
	return SummaryOf(run), nil
}

// --- Results -------------------------------------------------------------------

// Settle works out what a device's answer means for its target, in the run's
// mode. A refusal (res.Error) is never read as a script's own failure.
func Settle(mode string, res protocol.CommandResult) store.ScriptTargetResult {
	if res.Error != "" {
		return store.ScriptTargetResult{Outcome: store.ScriptOutcomeRefused, Error: clip(res.Error, 2000)}
	}
	var r protocol.ScriptResult
	if err := json.Unmarshal(res.Result, &r); err != nil {
		return store.ScriptTargetResult{Outcome: store.ScriptOutcomeFailed, Error: "The device's answer could not be read."}
	}
	out := store.ScriptTargetResult{Result: res.Result}
	var total int64
	for _, st := range []*protocol.ScriptStep{r.Script, r.Detect, r.Fix} {
		if st != nil {
			total += st.DurationMs
			out.Truncated = out.Truncated || st.Truncated
		}
	}
	out.DurationMs = &total
	exit := func(st *protocol.ScriptStep) *int { c := st.ExitCode; return &c }
	stepErr := func(st *protocol.ScriptStep) string { return clip(st.Error, 2000) }

	switch mode {
	case protocol.ScriptModeRun:
		st := r.Script
		switch {
		case st == nil:
			out.Outcome, out.Error = store.ScriptOutcomeFailed, "The device answered without running the script."
		case st.TimedOut:
			out.Outcome, out.ExitCode, out.Error = store.ScriptOutcomeTimedOut, exit(st), stepErr(st)
		case st.ExitCode == 0 && st.Error == "":
			out.Outcome, out.ExitCode = store.ScriptOutcomeOK, exit(st)
		default:
			out.Outcome, out.ExitCode, out.Error = store.ScriptOutcomeFailed, exit(st), stepErr(st)
		}
	case protocol.ScriptModeDetectFix, protocol.ScriptModeDryRun:
		d := r.Detect
		if d == nil {
			out.Outcome, out.Error = store.ScriptOutcomeDetectFailed, "The device answered without running detect."
			return out
		}
		out.DetectExit = exit(d)
		switch {
		case d.TimedOut:
			out.Outcome, out.Error = store.ScriptOutcomeTimedOut, "Detect timed out."
		case d.Error != "":
			out.Outcome, out.Error = store.ScriptOutcomeDetectFailed, stepErr(d)
		case d.ExitCode == protocol.DetectCompliant:
			out.Outcome = store.ScriptOutcomeCompliant
		case d.ExitCode != protocol.DetectNeedsFix:
			out.Outcome = store.ScriptOutcomeDetectFailed
			out.Error = fmt.Sprintf("Detect exited %d; it must exit 0 (compliant) or 1 (needs fixing).", d.ExitCode)
		case mode == protocol.ScriptModeDryRun:
			out.Outcome = store.ScriptOutcomeWouldFix
		case r.Fix == nil:
			out.Outcome, out.Error = store.ScriptOutcomeFixFailed, "Detect said this device needs fixing, but fix did not run."
		case r.Fix.TimedOut:
			out.Outcome, out.ExitCode, out.Error = store.ScriptOutcomeTimedOut, exit(r.Fix), "Fix timed out."
		case r.Fix.ExitCode == 0 && r.Fix.Error == "":
			out.Outcome, out.ExitCode = store.ScriptOutcomeFixed, exit(r.Fix)
		default:
			out.Outcome, out.ExitCode, out.Error = store.ScriptOutcomeFixFailed, exit(r.Fix), stepErr(r.Fix)
		}
	default:
		out.Outcome, out.Error = store.ScriptOutcomeFailed, "Unknown run mode."
	}
	return out
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// RecordCommandResult settles a script target from a device's answer to its
// command, if the command carried a script; any other command is left alone.
// The agent listener calls it for every command answer, after the command
// itself is completed. Returns the run id, or uuid.Nil.
func RecordCommandResult(ctx context.Context, db *store.DB, tenantID, deviceID, commandID uuid.UUID, res protocol.CommandResult) (uuid.UUID, error) {
	return db.SettleScriptTarget(ctx, tenantID, deviceID, commandID, func(mode string) store.ScriptTargetResult {
		return Settle(mode, res)
	})
}

// --- Retention -------------------------------------------------------------------

// SweepInterval is how often RunSweeps expires and purges.
const SweepInterval = 5 * time.Minute

// Sweep settles targets whose job expired unanswered, and clears output past
// each tenant's retention, across every tenant.
func Sweep(ctx context.Context, db *store.DB, now time.Time) (expired, purged int64, err error) {
	expired, err = db.ExpireScriptTargets(ctx, now)
	if err != nil {
		return 0, 0, err
	}
	purged, err = db.PurgeScriptOutput(ctx, now)
	return expired, purged, err
}

// RunSweeps runs Sweep every SweepInterval until ctx ends.
func RunSweeps(ctx context.Context, db *store.DB, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	t := time.NewTicker(SweepInterval)
	defer t.Stop()
	for {
		expired, purged, err := Sweep(ctx, db, time.Now())
		if err != nil && ctx.Err() == nil {
			log.Warn("script sweep failed", "err", err)
		} else if expired+purged > 0 {
			log.Info("script sweep", "expired", expired, "output_purged", purged)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// --- Signing -------------------------------------------------------------------

// signer loads the tenant's active bundle signing key, through the cache. The
// public key is part of the cache key, so a rotation is picked up on the next
// read.
func (s *Service) signer(ctx context.Context, tenantID uuid.UUID) (*pki.SigningKey, error) {
	rec, err := s.keys.EnsureSigningKey(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("scripts: signing key: %w", err)
	}
	now := s.now()
	s.mu.Lock()
	if c, ok := s.signers[tenantID]; ok && c.public == string(rec.PublicKey) && now.Before(c.expires) {
		s.mu.Unlock()
		return c.key, nil
	}
	s.mu.Unlock()
	key, err := pki.LoadSigningKey(ctx, rec.PublicKey, rec.PrivateKey, s.sealer)
	if err != nil {
		return nil, fmt.Errorf("scripts: load signing key: %w", err)
	}
	s.mu.Lock()
	s.signers[tenantID] = cachedSigner{public: string(rec.PublicKey), key: key, expires: now.Add(cacheTTL)}
	s.mu.Unlock()
	return key, nil
}
