package api

import (
	"net/http"
	"strconv"

	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/google/uuid"
)

// Patch operations closing the PRD P1 gaps (internal/server/patch:
// blackouts.go, stops.go, failures.go, distribution.go, encryption.go,
// selfservice.go, rulefilters.go).
//
//	GET    /api/v1/patch/blackouts                                         any member
//	POST   /api/v1/patch/blackouts                                         patch.deploy
//	PUT|DELETE /api/v1/patch/blackouts/{id}                                patch.deploy
//	GET    /api/v1/patch/stops               global, workspace, devices    any member
//	POST   /api/v1/patch/devices/{id}/install-halt {halt, reason}          patch.deploy
//	GET    /api/v1/patch/dead-letters                                      any member
//	POST   /api/v1/patch/dead-letters/{action} {deployment_id, endpoint_id, reason}  patch.deploy
//	POST   /api/v1/patch/devices/{id}/diagnostics {deployment_id, reason}  patch.deploy
//	GET    /api/v1/patch/diagnostics?device=                               any member
//	POST   /api/v1/patch/diagnostics/{id}/open {reason}                    patch.diagnostics.read
//	POST   /api/v1/patch/devices/{id}/wake {reason}                        patch.deploy
//	GET    /api/v1/patch/wake-requests?device=                             any member
//	GET    /api/v1/patch/site-sources                                      any member
//	GET    /api/v1/encryption/devices                                      any member
//	GET|PUT /api/v1/encryption/policy                                      PUT: patch.deploy
//	GET    /api/v1/encryption/requests                                     any member
//	POST   /api/v1/encryption/devices/{id}/escrow {reason}                 patch.deploy
//	POST   /api/v1/encryption/devices/{id}/enable {reason}                 patch.deploy
//	POST   /api/v1/encryption/requests/{id}/decide {approve, reason}       patch.approve
//	GET    /api/v1/encryption/devices/{id}/keys                            any member (no secrets)
//	POST   /api/v1/encryption/devices/{id}/keys/{key}/read {reason}        encryption.recovery_key.read
//	GET    /api/v1/patch/catalogue-apps                                    any member
//	POST   /api/v1/patch/catalogue-apps                                    patch.approve
//	POST   /api/v1/patch/catalogue-apps/{id}/retire                        patch.approve
//	POST   /api/v1/patch/catalogue-apps/{id}/assignments {group_id, intent} patch.deploy
//	DELETE /api/v1/patch/catalogue-assignments/{id}                        patch.deploy
//	GET    /api/v1/patch/app-requests                                      any member
//	POST   /api/v1/patch/app-requests/{id}/decide {approve, note}          patch.approve
//	GET    /api/v1/patch/dependencies                                      any member
//	PUT    /api/v1/patch/packages/{id}/dependencies {depends_on}           patch.approve
//	GET|POST /api/v1/patch/rule-holds                                      POST: patch.approve
//	DELETE /api/v1/patch/rule-holds/{id}                                   patch.approve
//
// The platform-wide stop is the operator's kill switch for product
// "patcher", feature "install" (POST /api/v1/platform/kill-switch); it is
// read here, never set.

func (s *Server) patchOpsRoutes() {
	h := func(pattern string, fn http.HandlerFunc) { s.mux.Handle(pattern, s.authenticated(fn)) }
	h("GET /api/v1/patch/blackouts", s.handleListBlackouts)
	h("POST /api/v1/patch/blackouts", s.handleCreateBlackout)
	h("PUT /api/v1/patch/blackouts/{id}", s.handleUpdateBlackout)
	h("DELETE /api/v1/patch/blackouts/{id}", s.handleDeleteBlackout)
	h("GET /api/v1/patch/stops", s.handlePatchStops)
	h("POST /api/v1/patch/devices/{id}/install-halt", s.handleDeviceInstallHalt)
	h("GET /api/v1/patch/dead-letters", s.handleListPatchDeadLetters)
	h("POST /api/v1/patch/dead-letters/{action}", s.handlePatchDeadLetterAction)
	h("POST /api/v1/patch/devices/{id}/diagnostics", s.handleRequestDiagnostics)
	h("GET /api/v1/patch/diagnostics", s.handleListDiagnostics)
	h("POST /api/v1/patch/diagnostics/{id}/open", s.handleOpenDiagnostics)
	h("POST /api/v1/patch/devices/{id}/wake", s.handleWakeDevice)
	h("GET /api/v1/patch/wake-requests", s.handleListWakeRequests)
	h("GET /api/v1/patch/site-sources", s.handleListSiteSources)
	h("GET /api/v1/encryption/devices", s.handleListDeviceEncryption)
	h("GET /api/v1/encryption/policy", s.handleGetEncryptionPolicy)
	h("PUT /api/v1/encryption/policy", s.handleSetEncryptionPolicy)
	h("GET /api/v1/encryption/requests", s.handleListEncryptionRequests)
	h("POST /api/v1/encryption/devices/{id}/escrow", s.handleRequestEscrow)
	h("POST /api/v1/encryption/devices/{id}/enable", s.handleRequestEnable)
	h("POST /api/v1/encryption/requests/{id}/decide", s.handleDecideEnable)
	h("GET /api/v1/encryption/devices/{id}/keys", s.handleListEscrowedKeys)
	h("POST /api/v1/encryption/devices/{id}/keys/{key}/read", s.handleReadRecoveryKey)
	h("GET /api/v1/patch/catalogue-apps", s.handleListApps)
	h("POST /api/v1/patch/catalogue-apps", s.handlePublishApp)
	h("POST /api/v1/patch/catalogue-apps/{id}/retire", s.handleRetireApp)
	h("POST /api/v1/patch/catalogue-apps/{id}/assignments", s.handleAssignApp)
	h("DELETE /api/v1/patch/catalogue-assignments/{id}", s.handleUnassignApp)
	h("GET /api/v1/patch/app-requests", s.handleListAppRequests)
	h("POST /api/v1/patch/app-requests/{id}/decide", s.handleDecideAppRequest)
	h("GET /api/v1/patch/dependencies", s.handleListDependencies)
	h("PUT /api/v1/patch/packages/{id}/dependencies", s.handleSetDependencies)
	h("GET /api/v1/patch/rule-holds", s.handleListRuleHolds)
	h("POST /api/v1/patch/rule-holds", s.handleCreateRuleHold)
	h("DELETE /api/v1/patch/rule-holds/{id}", s.handleDeleteRuleHold)
}

type reasonBody struct {
	Reason string `json:"reason"`
}

// pathUUID reads a uuid path value, answering 400 when it is not one.
func opsPathUUID(w http.ResponseWriter, r *http.Request, name string) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue(name))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed "+name)
		return uuid.Nil, false
	}
	return id, true
}

// readJSON decodes a body, answering 400 on failure.
func readJSON(w http.ResponseWriter, r *http.Request, into any) bool {
	if err := decodeJSON(w, r, into); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return false
	}
	return true
}

// patchDo writes the service's answer: v as JSON with status, or the error.
func (s *Server) patchDo(w http.ResponseWriter, r *http.Request, status int, v any, err error) {
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	if v == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, r, status, v)
}

// --- blackouts ------------------------------------------------------------

func (s *Server) handleListBlackouts(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	out, err := s.patch.ListBlackouts(r.Context(), tenantID)
	s.patchDo(w, r, http.StatusOK, map[string]any{"blackouts": out}, err)
}

func (s *Server) handleCreateBlackout(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var b patchsvc.Blackout
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.CreateBlackout(r.Context(), p.TenantID, patchActor(p.Email), b)
	s.patchDo(w, r, http.StatusCreated, out, err)
}

func (s *Server) handleUpdateBlackout(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	var b patchsvc.Blackout
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.UpdateBlackout(r.Context(), p.TenantID, patchActor(p.Email), id, b)
	s.patchDo(w, r, http.StatusOK, out, err)
}

func (s *Server) handleDeleteBlackout(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	s.patchDo(w, r, 0, nil, s.patch.DeleteBlackout(r.Context(), p.TenantID, patchActor(p.Email), id))
}

// --- stops ------------------------------------------------------------------

func (s *Server) handlePatchStops(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	global, err := s.patch.GlobalStop(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	ws, err := s.patch.InstallHalt(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	devices, err := s.patch.ListDeviceHalts(r.Context(), tenantID)
	s.patchDo(w, r, http.StatusOK, map[string]any{"global": global, "workspace": ws, "devices": devices}, err)
}

func (s *Server) handleDeviceInstallHalt(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	var body patchInstallHaltRequest
	if !readJSON(w, r, &body) {
		return
	}
	s.patchDo(w, r, 0, nil, s.patch.SetDeviceHalt(r.Context(), p.TenantID, patchActor(p.Email), id, body.Halt, body.Reason))
}

// --- dead letters and diagnostics ------------------------------------------

func (s *Server) handleListPatchDeadLetters(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	out, err := s.patch.ListDeadLetters(r.Context(), tenantID)
	s.patchDo(w, r, http.StatusOK, map[string]any{"dead_letters": out}, err)
}

type deadLetterBody struct {
	DeploymentID string `json:"deployment_id"`
	EndpointID   string `json:"endpoint_id"`
	Reason       string `json:"reason"`
}

func (s *Server) handlePatchDeadLetterAction(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var b deadLetterBody
	if !readJSON(w, r, &b) {
		return
	}
	actor := patchActor(p.Email)
	switch r.PathValue("action") {
	case "retry":
		s.patchDo(w, r, 0, nil, s.patch.RetryDeadLetter(r.Context(), p.TenantID, actor, b.DeploymentID, b.EndpointID, b.Reason))
	case "abandon":
		s.patchDo(w, r, 0, nil, s.patch.AbandonDeadLetter(r.Context(), p.TenantID, actor, b.DeploymentID, b.EndpointID, b.Reason))
	default:
		writeError(w, r, http.StatusBadRequest, "action must be retry or abandon")
	}
}

type diagnosticsBody struct {
	DeploymentID string `json:"deployment_id"`
	Reason       string `json:"reason"`
}

func (s *Server) handleRequestDiagnostics(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	var b diagnosticsBody
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.RequestDiagnostics(r.Context(), p.TenantID, patchActor(p.Email), id, b.DeploymentID, b.Reason)
	s.patchDo(w, r, http.StatusAccepted, out, err)
}

func (s *Server) handleListDiagnostics(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	var dev *uuid.UUID
	if v := r.URL.Query().Get("device"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device")
			return
		}
		dev = &id
	}
	out, err := s.patch.ListDiagnostics(r.Context(), tenantID, dev)
	s.patchDo(w, r, http.StatusOK, map[string]any{"diagnostics": out}, err)
}

// handleOpenDiagnostics returns the bundle (a gzip tar) as a download. A
// POST, so the reason travels in the body and the audit row, not a URL.
func (s *Server) handleOpenDiagnostics(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDiagnosticsRead)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	var b reasonBody
	if !readJSON(w, r, &b) {
		return
	}
	plain, d, err := s.patch.OpenDiagnostics(r.Context(), p.TenantID, patchActor(p.Email), id, b.Reason)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", `attachment; filename="diagnostics-`+d.DeviceID.String()+`.tar.gz"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(plain)))
	_, _ = w.Write(plain)
}

// --- distribution -------------------------------------------------------------

func (s *Server) handleWakeDevice(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	var b reasonBody
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.WakeDevice(r.Context(), p.TenantID, patchActor(p.Email), id, b.Reason)
	s.patchDo(w, r, http.StatusAccepted, out, err)
}

func (s *Server) handleListWakeRequests(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	var dev *uuid.UUID
	if v := r.URL.Query().Get("device"); v != "" {
		id, err := uuid.Parse(v)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device")
			return
		}
		dev = &id
	}
	out, err := s.patch.ListWakeRequests(r.Context(), tenantID, dev)
	s.patchDo(w, r, http.StatusOK, map[string]any{"wakes": out}, err)
}

func (s *Server) handleListSiteSources(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	out, err := s.patch.ListSiteSources(r.Context(), tenantID)
	s.patchDo(w, r, http.StatusOK, map[string]any{"sites": out}, err)
}

// --- encryption -----------------------------------------------------------------

func (s *Server) handleListDeviceEncryption(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	pol, err := s.patch.GetEncryptionPolicy(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	out, err := s.patch.ListDeviceEncryption(r.Context(), tenantID)
	s.patchDo(w, r, http.StatusOK, map[string]any{"policy": pol, "devices": out}, err)
}

func (s *Server) handleGetEncryptionPolicy(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	out, err := s.patch.GetEncryptionPolicy(r.Context(), tenantID)
	s.patchDo(w, r, http.StatusOK, out, err)
}

func (s *Server) handleSetEncryptionPolicy(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var b patchsvc.EncryptionPolicy
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.SetEncryptionPolicy(r.Context(), p.TenantID, patchActor(p.Email), b)
	s.patchDo(w, r, http.StatusOK, out, err)
}

func (s *Server) handleListEncryptionRequests(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	out, err := s.patch.ListEncryptionRequests(r.Context(), tenantID)
	s.patchDo(w, r, http.StatusOK, map[string]any{"requests": out}, err)
}

func (s *Server) handleRequestEscrow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	var b reasonBody
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.RequestEscrow(r.Context(), p.TenantID, patchActor(p.Email), id, b.Reason)
	s.patchDo(w, r, http.StatusAccepted, out, err)
}

func (s *Server) handleRequestEnable(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	var b reasonBody
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.RequestEnable(r.Context(), p.TenantID, patchActor(p.Email), id, b.Reason)
	s.patchDo(w, r, http.StatusCreated, out, err)
}

type decideBody struct {
	Approve bool   `json:"approve"`
	Reason  string `json:"reason"`
	Note    string `json:"note"`
}

func (s *Server) handleDecideEnable(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	var b decideBody
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.DecideEnable(r.Context(), p.TenantID, patchActor(p.Email), id, b.Approve, b.Reason)
	s.patchDo(w, r, http.StatusOK, out, err)
}

func (s *Server) handleListEscrowedKeys(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	out, err := s.patch.ListEscrowedKeys(r.Context(), tenantID, id)
	s.patchDo(w, r, http.StatusOK, map[string]any{"keys": out}, err)
}

func (s *Server) handleReadRecoveryKey(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.EncryptionKeyRead)
	if !ok {
		return
	}
	dev, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	key, ok := opsPathUUID(w, r, "key")
	if !ok {
		return
	}
	var b reasonBody
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.ReadRecoveryKey(r.Context(), p.TenantID, patchActor(p.Email), dev, key, b.Reason)
	if err == nil {
		w.Header().Set("Cache-Control", "no-store")
	}
	s.patchDo(w, r, http.StatusOK, out, err)
}

// --- self-service -----------------------------------------------------------

func (s *Server) handleListApps(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	out, err := s.patch.ListApps(r.Context(), tenantID)
	s.patchDo(w, r, http.StatusOK, map[string]any{"apps": out}, err)
}

func (s *Server) handlePublishApp(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	var b patchsvc.AppInput
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.PublishApp(r.Context(), p.TenantID, patchActor(p.Email), b)
	s.patchDo(w, r, http.StatusCreated, out, err)
}

func (s *Server) handleRetireApp(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	s.patchDo(w, r, 0, nil, s.patch.RetireApp(r.Context(), p.TenantID, patchActor(p.Email), id))
}

type assignBody struct {
	GroupID *uuid.UUID `json:"group_id"`
	Intent  string     `json:"intent"`
}

func (s *Server) handleAssignApp(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	var b assignBody
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.AssignApp(r.Context(), p.TenantID, patchActor(p.Email), id, b.GroupID, b.Intent)
	s.patchDo(w, r, http.StatusCreated, out, err)
}

func (s *Server) handleUnassignApp(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	s.patchDo(w, r, 0, nil, s.patch.UnassignApp(r.Context(), p.TenantID, patchActor(p.Email), id))
}

func (s *Server) handleListAppRequests(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	out, err := s.patch.ListAppRequests(r.Context(), tenantID)
	s.patchDo(w, r, http.StatusOK, map[string]any{"requests": out}, err)
}

func (s *Server) handleDecideAppRequest(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	var b decideBody
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.DecideAppRequest(r.Context(), p.TenantID, patchActor(p.Email), id, b.Approve, b.Note)
	s.patchDo(w, r, http.StatusOK, out, err)
}

func (s *Server) handleListDependencies(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	out, err := s.patch.ListDependencies(r.Context(), tenantID)
	s.patchDo(w, r, http.StatusOK, map[string]any{"dependencies": out}, err)
}

type dependenciesBody struct {
	DependsOn []string `json:"depends_on"`
}

func (s *Server) handleSetDependencies(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	var b dependenciesBody
	if !readJSON(w, r, &b) {
		return
	}
	s.patchDo(w, r, 0, nil, s.patch.SetDependencies(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"), b.DependsOn))
}

// --- rule holds --------------------------------------------------------------

func (s *Server) handleListRuleHolds(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	out, err := s.patch.ListRuleHolds(r.Context(), tenantID)
	s.patchDo(w, r, http.StatusOK, map[string]any{"holds": out}, err)
}

func (s *Server) handleCreateRuleHold(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	var b patchsvc.RuleHold
	if !readJSON(w, r, &b) {
		return
	}
	out, err := s.patch.CreateRuleHold(r.Context(), p.TenantID, patchActor(p.Email), b)
	s.patchDo(w, r, http.StatusCreated, out, err)
}

func (s *Server) handleDeleteRuleHold(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	id, ok := opsPathUUID(w, r, "id")
	if !ok {
		return
	}
	s.patchDo(w, r, 0, nil, s.patch.DeleteRuleHold(r.Context(), p.TenantID, patchActor(p.Email), id))
}
