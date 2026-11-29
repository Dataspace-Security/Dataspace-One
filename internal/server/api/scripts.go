package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/scripts"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The script library (Devices, Scripts): tenant scripts with risk tiers, runs
// on devices or groups, the dry run of a detect/fix pair, and run history.
// internal/server/scripts holds the rules; this file is who may do what.
//
// Two gates, both named script.run (scripts.Capability):
//
//   - the capability: a workspace switch an owner turns on in Settings,
//     Security controls. Off, nothing runs -- not even a dry run -- whoever
//     asks. The switch belongs to the security-controls work; it is wired in
//     here with SetScriptCapability, and until it is, it reads as off.
//   - the permission: whoever runs, writes or approves a script must hold it.
//     Until the RBAC catalogue carries script.run, owners and administrators
//     hold it and nobody else does.
//
// Then the tier raises the bar: read-only and change need the permission and
// a reason; high also needs a fresh second factor (step-up) and always a
// second person, through change approvals as script.run.high.

// scriptRunPermission is the RBAC permission, by its coordinated name.
const scriptRunPermission = rbac.Permission(scripts.Capability)

// scriptState is the API's part of the script library.
type scriptState struct {
	svc *scripts.Service
	// capability reports whether the workspace has switched script.run on.
	// Nil until the security-controls switch is wired; nil reads as off.
	capability func(ctx context.Context, tenantID uuid.UUID) (bool, error)
}

// SetScriptCapability wires the workspace switch that lets scripts run at
// all (Settings, Security controls, "script.run"). Call before serving.
func (s *Server) SetScriptCapability(f func(ctx context.Context, tenantID uuid.UUID) (bool, error)) {
	s.scripts.capability = f
}

// Scripts exposes the script service, for main to share with other features.
func (s *Server) Scripts() *scripts.Service { return s.scripts.svc }

// setupScripts builds the service and registers the high-tier approval.
func (s *Server) setupScripts() {
	var keys scripts.KeySource
	if s.bundles != nil {
		keys = s.bundles
	}
	s.scripts.svc = scripts.New(s.db, s.sealer, keys, s.log)
	if s.commands != nil {
		s.scripts.svc.SetNotifier(s.commands.Pending())
	}
	// Scripts run only while the workspace has the switch on (the owner turns
	// it under Security controls). Without this wiring the switch reads as off
	// and no script ever runs.
	s.SetScriptCapability(itops.CapabilityCheck(s.db, protocol.CapabilityScriptExecution))
	s.registerScriptRunExecutor()
}

func (s *Server) registerScripts() {
	s.mux.Handle("GET /api/v1/scripts", s.authenticated(s.handleListScripts))
	s.mux.Handle("POST /api/v1/scripts", s.authenticated(s.handleCreateScript))
	s.mux.Handle("GET /api/v1/scripts/templates", s.authenticated(s.handleScriptTemplates))
	s.mux.Handle("POST /api/v1/scripts/lint", s.authenticated(s.handleLintScript))
	s.mux.Handle("GET /api/v1/scripts/settings", s.authenticated(s.handleGetScriptSettings))
	s.mux.Handle("PUT /api/v1/scripts/settings", s.authenticated(s.handlePutScriptSettings))
	s.mux.Handle("GET /api/v1/scripts/{id}", s.authenticated(s.handleGetScript))
	s.mux.Handle("POST /api/v1/scripts/{id}/versions", s.authenticated(s.handleReviseScript))
	s.mux.Handle("POST /api/v1/scripts/{id}/archive", s.authenticated(s.handleArchiveScript))
	s.mux.Handle("POST /api/v1/scripts/{id}/restore", s.authenticated(s.handleRestoreScript))
	s.mux.Handle("POST /api/v1/scripts/{id}/runs", s.authenticated(s.handleRunScript))
	s.mux.Handle("GET /api/v1/script-runs", s.authenticated(s.handleListScriptRuns))
	s.mux.Handle("GET /api/v1/script-runs/{id}", s.authenticated(s.handleGetScriptRun))
	s.mux.Handle("GET /api/v1/devices/{id}/script-runs", s.authenticated(s.handleDeviceScriptRuns))
}

// --- Gates -------------------------------------------------------------------------

// scriptPermitted reports whether p holds script.run, falling back to owner
// and admin while the catalogue does not know the permission.
func scriptPermitted(set rbac.Set, p tenancy.Principal) bool {
	if rbac.Known(scriptRunPermission) {
		return set.Has(scriptRunPermission)
	}
	return p.Role == "owner" || p.Role == "admin"
}

// scriptApprovePermission is what approving a high-tier run needs: the
// permission to run it, or -- while the catalogue does not know it --
// approval.configure, an administrator's.
func scriptApprovePermission() rbac.Permission {
	if rbac.Known(scriptRunPermission) {
		return scriptRunPermission
	}
	return rbac.ApprovalConfigure
}

// requireScriptRun is the permission guard for writing and running scripts.
func (s *Server) requireScriptRun(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return tenancy.Principal{}, false
	}
	set, grant, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return tenancy.Principal{}, false
	}
	if !scriptPermitted(set, p) {
		s.auditOn(r, p, "authz.denied", "permission", string(scriptRunPermission),
			map[string]any{"permission": string(scriptRunPermission)})
		writeError(w, r, http.StatusForbidden, "running and writing scripts needs the script.run permission")
		return tenancy.Principal{}, false
	}
	p.ElevationGrantID = grant
	return p, true
}

// scriptReader admits who may read the library and its runs: whoever may
// run scripts, and the auditor.
func (s *Server) scriptReader(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return tenancy.Principal{}, false, false
	}
	set, grant, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return tenancy.Principal{}, false, false
	}
	canRun := scriptPermitted(set, p)
	if !canRun && !set.Has(rbac.ExportRead) {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return tenancy.Principal{}, false, false
	}
	p.ElevationGrantID = grant
	return p, canRun, true
}

// capabilityOn reports the workspace switch. Nil (not wired yet) is off.
func (s *Server) scriptCapabilityOn(ctx context.Context, tenantID uuid.UUID) (on, wired bool, err error) {
	if s.scripts.capability == nil {
		return false, false, nil
	}
	on, err = s.scripts.capability(ctx, tenantID)
	return on, true, err
}

// requireScriptCapability answers 403 unless the workspace has script.run on.
func (s *Server) requireScriptCapability(w http.ResponseWriter, r *http.Request, p tenancy.Principal) bool {
	on, _, err := s.scriptCapabilityOn(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return false
	}
	if !on {
		writeErrorCode(w, r, http.StatusForbidden, "capability_off",
			"Running scripts is switched off for this workspace. An owner can switch on script.run in Settings, Security controls.",
			map[string]any{"capability": scripts.Capability})
		return false
	}
	return true
}

func actorOf(r *http.Request, p tenancy.Principal) scripts.Actor {
	uid := p.UserID
	a := scripts.Actor{UserID: &uid, Email: p.Email, AuditExtra: map[string]any{}}
	if p.ElevationGrantID != uuid.Nil {
		a.AuditExtra["elevation_grant"] = p.ElevationGrantID.String()
	}
	if r != nil {
		if stepUp := stepUpAuditDetail(r.Context()); stepUp != nil {
			a.AuditExtra["step_up"] = stepUp
		}
	}
	return a
}

// scriptError maps the package's errors onto statuses.
func (s *Server) scriptError(w http.ResponseWriter, r *http.Request, err error) {
	var le *scripts.LintError
	switch {
	case errors.As(err, &le):
		writeJSON(w, r, http.StatusBadRequest, map[string]any{"error": le.Msg, "lint": le.Lint})
	case errors.Is(err, scripts.ErrInvalid):
		writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), scripts.ErrInvalid.Error()+": "))
	case errors.Is(err, scripts.ErrNoTargets):
		writeError(w, r, http.StatusBadRequest, "choose at least one device or group with devices in it")
	case errors.Is(err, scripts.ErrDigest):
		writeError(w, r, http.StatusConflict, "the script changed since this run was asked for; ask again")
	case errors.Is(err, scripts.ErrTargetsGrew):
		writeError(w, r, http.StatusConflict, "this run "+strings.TrimPrefix(err.Error(), scripts.ErrTargetsGrew.Error()+": "))
	case errors.Is(err, scripts.ErrNotConfigured):
		writeError(w, r, http.StatusServiceUnavailable, "running scripts needs a key encryption key on this deployment")
	case errors.Is(err, store.ErrScriptNotFound):
		writeError(w, r, http.StatusNotFound, "no such script")
	case errors.Is(err, store.ErrScriptRunNotFound):
		writeError(w, r, http.StatusNotFound, "no such run")
	case errors.Is(err, store.ErrScriptArchived):
		writeError(w, r, http.StatusConflict, "this script is archived")
	case errors.Is(err, store.ErrScriptNameTaken):
		writeError(w, r, http.StatusConflict, "a script with this name already exists")
	case errors.Is(err, store.ErrScriptVersionStale):
		writeError(w, r, http.StatusConflict, "someone saved a newer version while you were editing; reload it first")
	default:
		s.fail(w, r, err)
	}
}

// decodeScriptJSON reads a body large enough for a script and its fix.
func decodeScriptJSON(w http.ResponseWriter, r *http.Request, into any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, 2*protocol.ScriptMaxBodyBytes+(32<<10))).Decode(into)
}

func pathUUID(w http.ResponseWriter, r *http.Request, what string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed "+what+" id")
		return uuid.Nil, false
	}
	return id, true
}

// --- The library -----------------------------------------------------------------

func (s *Server) handleListScripts(w http.ResponseWriter, r *http.Request) {
	p, canRun, ok := s.scriptReader(w, r)
	if !ok {
		return
	}
	list, err := s.db.ListScripts(r.Context(), p.TenantID, r.URL.Query().Get("archived") == "true")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	on, wired, err := s.scriptCapabilityOn(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	settings, err := s.db.GetScriptSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"scripts":  list,
		"rules":    scripts.Rules,
		"settings": settings,
		"capability": map[string]any{
			"name": scripts.Capability, "enabled": on, "wired": wired,
		},
		"can_run":  canRun,
		"can_sign": s.scripts.svc.Ready(),
		"is_owner": p.Role == "owner",
	})
}

func (s *Server) handleScriptTemplates(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.scriptReader(w, r); !ok {
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"templates": scripts.Templates()})
}

// handleLintScript checks a draft without storing it, for the editor.
func (s *Server) handleLintScript(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.scriptReader(w, r); !ok {
		return
	}
	var d scripts.Draft
	if err := decodeScriptJSON(w, r, &d); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	lint, err := scripts.Check(d)
	out := map[string]any{"lint": lint, "ok": err == nil}
	if err != nil {
		var le *scripts.LintError
		if errors.As(err, &le) {
			out["error"] = le.Msg
		} else {
			out["error"] = strings.TrimPrefix(err.Error(), scripts.ErrInvalid.Error()+": ")
		}
	}
	writeJSON(w, r, http.StatusOK, out)
}

type createScriptRequest struct {
	scripts.Draft
	// TemplateKey adds a starter; the draft fields, when given, override it.
	TemplateKey string `json:"template_key"`
}

func (s *Server) handleCreateScript(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireScriptRun(w, r)
	if !ok {
		return
	}
	var req createScriptRequest
	if err := decodeScriptJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	d := req.Draft
	if req.TemplateKey != "" {
		t, found := scripts.TemplateByKey(req.TemplateKey)
		if !found {
			writeError(w, r, http.StatusBadRequest, "no such template")
			return
		}
		d = scripts.Draft{Name: t.Name, Description: t.Description, Kind: t.Kind, Shell: t.Shell, Tier: t.Tier,
			Body: t.Body, FixBody: t.FixBody, TimeoutSeconds: t.TimeoutSeconds, Note: "From the starter template"}
		if req.Name != "" {
			d.Name = req.Name
		}
	}
	sc, lint, err := s.scripts.svc.Create(r.Context(), p.TenantID, actorOf(r, p), d, req.TemplateKey)
	if err != nil {
		s.scriptError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{"script": sc, "lint": lint})
}

func (s *Server) handleGetScript(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.scriptReader(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "script")
	if !ok {
		return
	}
	sc, err := s.db.GetScript(r.Context(), p.TenantID, id)
	if err != nil {
		s.scriptError(w, r, err)
		return
	}
	versions, err := s.db.ScriptVersions(r.Context(), p.TenantID, id)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"script": sc, "versions": versions, "lint": scripts.Lint(sc.Current.Body, sc.Current.FixBody)})
}

type reviseScriptRequest struct {
	scripts.Draft
	BaseVersion int `json:"base_version"`
}

func (s *Server) handleReviseScript(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireScriptRun(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "script")
	if !ok {
		return
	}
	var req reviseScriptRequest
	if err := decodeScriptJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if req.BaseVersion < 1 {
		writeError(w, r, http.StatusBadRequest, "base_version, the version you edited, is required")
		return
	}
	sc, lint, err := s.scripts.svc.Revise(r.Context(), p.TenantID, actorOf(r, p), id, req.BaseVersion, req.Draft)
	if err != nil {
		s.scriptError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"script": sc, "lint": lint})
}

func (s *Server) handleArchiveScript(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireScriptRun(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "script")
	if !ok {
		return
	}
	if err := s.scripts.svc.Archive(r.Context(), p.TenantID, actorOf(r, p), id); err != nil {
		s.scriptError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleRestoreScript undoes an archive: the same permission, the same audit
// trail. A live script that has taken the name since refuses it with 409.
func (s *Server) handleRestoreScript(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireScriptRun(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "script")
	if !ok {
		return
	}
	if err := s.scripts.svc.Restore(r.Context(), p.TenantID, actorOf(r, p), id); err != nil {
		if errors.Is(err, store.ErrScriptNameTaken) {
			writeError(w, r, http.StatusConflict, "a live script already has this name; rename or archive that one first")
			return
		}
		if errors.Is(err, store.ErrScriptNotFound) {
			writeError(w, r, http.StatusNotFound, "no such archived script")
			return
		}
		s.scriptError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// --- Settings -------------------------------------------------------------------------

func (s *Server) handleGetScriptSettings(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.scriptReader(w, r)
	if !ok {
		return
	}
	settings, err := s.db.GetScriptSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, settings)
}

type scriptSettingsRequest struct {
	AllowUserInstalls   *bool `json:"allow_user_installs"`
	OutputRetentionDays *int  `json:"output_retention_days"`
}

// handlePutScriptSettings is owner-only: letting per-user installs run
// scripts is a workspace security decision, and turning it on is a step-up.
func (s *Server) handlePutScriptSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner")
	if !ok {
		return
	}
	var req scriptSettingsRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	before, err := s.db.GetScriptSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	after := before
	if req.AllowUserInstalls != nil {
		after.AllowUserInstalls = *req.AllowUserInstalls
	}
	if req.OutputRetentionDays != nil {
		after.OutputRetentionDays = *req.OutputRetentionDays
	}
	if after.OutputRetentionDays < 1 || after.OutputRetentionDays > 365 {
		writeError(w, r, http.StatusBadRequest, "output is kept for 1 to 365 days")
		return
	}
	if after.AllowUserInstalls && !before.AllowUserInstalls && !s.requireStepUp(w, r, p, "script.allow_user_installs") {
		return
	}
	detail := map[string]any{
		"allow_user_installs":   map[string]any{"from": before.AllowUserInstalls, "to": after.AllowUserInstalls},
		"output_retention_days": map[string]any{"from": before.OutputRetentionDays, "to": after.OutputRetentionDays},
	}
	a := actorOf(r, p)
	for k, v := range a.AuditExtra {
		detail[k] = v
	}
	raw, _ := json.Marshal(detail)
	if err := s.db.SetScriptSettings(r.Context(), p.TenantID, after, p.UserID, store.AuditEntry{
		ActorID: a.UserID, ActorEmail: p.Email, Action: "script.settings", TargetType: "tenant",
		TargetID: p.TenantID.String(), Detail: raw,
	}); err != nil {
		s.fail(w, r, err)
		return
	}
	out, err := s.db.GetScriptSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

// --- Running ----------------------------------------------------------------------------

type runScriptRequest struct {
	Mode      string      `json:"mode"`
	Version   int         `json:"version"`
	DeviceIDs []uuid.UUID `json:"device_ids"`
	GroupIDs  []uuid.UUID `json:"group_ids"`
	// Rings target the live devices in these rollout rings, resolved when
	// the run starts (gaps-p7, GB6).
	Rings  []int16 `json:"rings,omitempty"`
	Reason string  `json:"reason"`
}

// scriptRunParams is what a high-tier run's change approval stores: the
// exact version and its digest, so what is approved is what runs.
type scriptRunParams struct {
	ScriptID   uuid.UUID   `json:"script_id"`
	ScriptName string      `json:"script_name"`
	Version    int         `json:"version"`
	Digest     string      `json:"digest"`
	Mode       string      `json:"mode"`
	DeviceIDs  []uuid.UUID `json:"device_ids"`
	GroupIDs   []uuid.UUID `json:"group_ids"`
	Rings      []int16     `json:"rings,omitempty"`
	Devices    int         `json:"devices"`
	Reason     string      `json:"reason"`
}

func (s *Server) handleRunScript(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireScriptRun(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "script")
	if !ok {
		return
	}
	var req runScriptRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if !s.requireScriptCapability(w, r, p) {
		return
	}
	if !s.scripts.svc.Ready() {
		s.scriptError(w, r, scripts.ErrNotConfigured)
		return
	}
	reason, err := scripts.CheckReason(req.Reason)
	if err != nil {
		s.scriptError(w, r, err)
		return
	}
	run := scripts.RunRequest{
		ScriptID: id, Version: req.Version, Mode: req.Mode, DeviceIDs: req.DeviceIDs, GroupIDs: req.GroupIDs,
		Rings: req.Rings, Reason: reason, Source: "console",
	}
	plan, err := s.scripts.svc.Plan(r.Context(), p.TenantID, run)
	if err != nil {
		s.scriptError(w, r, err)
		return
	}

	if plan.Tier == protocol.ScriptTierHigh {
		// A fresh second factor from the one asking, and always a second
		// person: there is no direct mode for a high-tier script.
		if !s.requireStepUp(w, r, p, store.ChangeActionScriptRunHigh) {
			return
		}
		a, err := s.changes.Request(r.Context(), p, store.ChangeActionScriptRunHigh, scriptRunParams{
			ScriptID: plan.Script.ID, ScriptName: plan.Script.Name, Version: plan.Version.Version,
			Digest: plan.Version.Digest, Mode: plan.Mode, DeviceIDs: req.DeviceIDs, GroupIDs: req.GroupIDs,
			Rings: req.Rings, Devices: len(plan.Devices), Reason: reason,
		}, reason)
		if err != nil {
			s.changeError(w, r, err)
			return
		}
		writeJSON(w, r, http.StatusAccepted, map[string]any{
			"approval_id": a.ID, "status": a.Status, "action": a.Action, "expires_at": a.ExpiresAt,
			"message": "A high-tier script needs a second person to approve it before it runs.",
		})
		return
	}

	run.Version = plan.Version.Version
	run.Digest = plan.Version.Digest
	run.Mode = plan.Mode
	run.Actor = actorOf(r, p)
	out, err := s.scripts.svc.Start(r.Context(), p.TenantID, run)
	if err != nil {
		s.scriptError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, map[string]any{"run": out, "summary": scripts.SummaryOf(out)})
}

// registerScriptRunExecutor installs script.run.high: a high-tier run that
// waited for a second person. Checked again at approval -- the workspace
// switch must still be on and the version must still be the one approved --
// and started right after the approval commits, as the requester, with the
// approver on the run and its audit entry.
func (s *Server) registerScriptRunExecutor() {
	s.changes.Register(store.ChangeActionScriptRunHigh, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			var rp scriptRunParams
			if err := json.Unmarshal(raw, &rp); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			if rp.ScriptID == uuid.Nil || rp.Version < 1 || len(rp.Digest) != 64 ||
				(len(rp.DeviceIDs) == 0 && len(rp.GroupIDs) == 0 && len(rp.Rings) == 0) {
				return fmt.Errorf("%w: a script version, its digest and targets are required", changeapproval.ErrInvalidParams)
			}
			if _, err := scripts.CheckReason(rp.Reason); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			return nil
		},
		Apply: func(ctx context.Context, _ pgx.Tx, _ tenancy.Principal, a store.ChangeApproval) error {
			var rp scriptRunParams
			if err := json.Unmarshal(a.Params, &rp); err != nil {
				return err
			}
			on, _, err := s.scriptCapabilityOn(ctx, a.TenantID)
			if err != nil {
				return err
			}
			if !on {
				return fmt.Errorf("%w: running scripts has been switched off for this workspace", changeapproval.ErrInvalidParams)
			}
			// Rings and groups are resolved again here and at the start: a
			// run that now reaches more devices than the approver was shown
			// is refused, and the approval stays pending until the
			// requester asks again (gaps security L6).
			if _, err := s.scripts.svc.Plan(ctx, a.TenantID, scripts.RunRequest{
				ScriptID: rp.ScriptID, Version: rp.Version, Digest: rp.Digest, Mode: rp.Mode,
				DeviceIDs: rp.DeviceIDs, GroupIDs: rp.GroupIDs, Rings: rp.Rings, MaxDevices: rp.Devices,
			}); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			return nil
		},
		AfterCommit: func(ctx context.Context, approver tenancy.Principal, a store.ChangeApproval) error {
			var rp scriptRunParams
			if err := json.Unmarshal(a.Params, &rp); err != nil {
				return err
			}
			requester := a.RequestedBy
			approverID := approver.UserID
			id := a.ID
			extra := map[string]any{}
			if approver.ElevationGrantID != uuid.Nil {
				extra["approver_elevation_grant"] = approver.ElevationGrantID.String()
			}
			_, err := s.scripts.svc.Start(ctx, a.TenantID, scripts.RunRequest{
				ScriptID: rp.ScriptID, Version: rp.Version, Digest: rp.Digest, Mode: rp.Mode,
				DeviceIDs: rp.DeviceIDs, GroupIDs: rp.GroupIDs, Rings: rp.Rings, Reason: rp.Reason, Source: "console",
				MaxDevices:       rp.Devices,
				Actor:            scripts.Actor{UserID: &requester, Email: a.RequestedByEmail, AuditExtra: extra},
				ApprovedBy:       &scripts.Actor{UserID: &approverID, Email: approver.Email},
				ChangeApprovalID: &id,
			})
			return err
		},
	})
}

// --- History ------------------------------------------------------------------------------

func limitParam(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	return n
}

func (s *Server) handleListScriptRuns(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.scriptReader(w, r)
	if !ok {
		return
	}
	f := store.ScriptRunFilter{Limit: limitParam(r)}
	if v := r.URL.Query().Get("script_id"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed script_id")
			return
		}
		f.ScriptID = &id
	}
	runs, err := s.db.ListScriptRuns(r.Context(), p.TenantID, f)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	out := make([]scripts.Summary, 0, len(runs))
	for _, run := range runs {
		out = append(out, scripts.SummaryOf(run))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"runs": out})
}

func (s *Server) handleGetScriptRun(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.scriptReader(w, r)
	if !ok {
		return
	}
	id, ok := pathUUID(w, r, "run")
	if !ok {
		return
	}
	run, err := s.db.GetScriptRun(r.Context(), p.TenantID, id)
	if err != nil {
		s.scriptError(w, r, err)
		return
	}
	targets, err := s.db.ScriptRunTargets(r.Context(), p.TenantID, id, nil)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"summary": scripts.SummaryOf(run), "targets": targets})
}

// handleDeviceScriptRuns is the device drawer's list: the runs that included
// this device, each with this device's own result.
func (s *Server) handleDeviceScriptRuns(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.scriptReader(w, r)
	if !ok {
		return
	}
	deviceID, ok := s.deviceIDOr400(w, r)
	if !ok {
		return
	}
	runs, err := s.db.ListScriptRuns(r.Context(), p.TenantID, store.ScriptRunFilter{DeviceID: &deviceID, Limit: limitParam(r)})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	type deviceRun struct {
		Run    store.ScriptRun        `json:"run"`
		Target *store.ScriptRunTarget `json:"target,omitempty"`
	}
	out := make([]deviceRun, 0, len(runs))
	for _, run := range runs {
		targets, err := s.db.ScriptRunTargets(r.Context(), p.TenantID, run.ID, &deviceID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		dr := deviceRun{Run: run}
		if len(targets) > 0 {
			dr.Target = &targets[0]
		}
		out = append(out, dr)
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"runs": out})
}
