package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/changeapproval"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Patching live: the console surface of the one Patches page.
//
//	GET  /api/v1/patch/compliance?group=          the compliance figure (Home, the page header)
//	GET  /api/v1/patch/updates?group=             compliance + every patch, KEV first
//	PUT  /api/v1/patch/packages/{id}/meta         classification and CVEs     patch.approve
//	POST /api/v1/patch/packages/{id}/defer        {until, reason}             patch.approve
//	POST /api/v1/patch/packages/{id}/expedite     {reason}; KEV only          patch.deploy (+ change approval)
//	POST /api/v1/patch/deployments/{id}/pull      {to_ring, reason}           patch.deploy
//	GET  /api/v1/patch/kev                        the last KEV import
//	POST /api/v1/patch/kev                        the CISA KEV JSON           patch.intake
//	GET  /api/v1/patch/rules                      auto-approve rules
//	POST /api/v1/patch/rules                                                  patch.approve
//	PUT|DELETE /api/v1/patch/rules/{id}                                       patch.approve
//	GET|PUT /api/v1/patch/settings/reboot         the reboot policy           PUT: patch.deploy
//	GET  /api/v1/patch/controls?all=1             compensating controls
//	POST /api/v1/patch/controls                                               patch.approve
//	PUT  /api/v1/patch/controls/{id}                                          patch.approve
//	POST /api/v1/patch/controls/{id}/retire       {reason}                    patch.approve
//	GET  /api/v1/patch/devices/{id}               one device: state, missing patches, reboot
//
// Every route is behind patchConfigured (503 without a patch plane, 403
// without Patcher); reads are open to any member, like the other patch reads,
// and the tenant always comes from the Principal. The service audits each
// change on the tenant's chain.

func (s *Server) patchLiveRoutes() {
	s.mux.Handle("GET /api/v1/patch/compliance", s.authenticated(s.handlePatchCompliance))
	s.mux.Handle("GET /api/v1/patch/updates", s.authenticated(s.handlePatchUpdates))
	s.mux.Handle("GET /api/v1/patch/repo-updates", s.authenticated(s.handlePatchRepoUpdates))
	s.mux.Handle("PUT /api/v1/patch/packages/{id}/meta", s.authenticated(s.handlePatchPackageMeta))
	s.mux.Handle("POST /api/v1/patch/packages/{id}/defer", s.authenticated(s.handlePatchDefer))
	s.mux.Handle("POST /api/v1/patch/packages/{id}/expedite", s.authenticated(s.handlePatchExpedite))
	s.mux.Handle("POST /api/v1/patch/deployments/{id}/pull", s.authenticated(s.handlePatchPull))
	s.mux.Handle("GET /api/v1/patch/kev", s.authenticated(s.handleGetPatchKEV))
	s.mux.Handle("POST /api/v1/patch/kev", s.authenticated(s.handleImportPatchKEV))
	s.mux.Handle("POST /api/v1/patch/kev/fetch", s.authenticated(s.handleFetchPatchKEV))
	s.mux.Handle("POST /api/v1/patch/cve-scores", s.authenticated(s.handleImportCVEScores))
	s.mux.Handle("GET /api/v1/patch/rules", s.authenticated(s.handleListPatchRules))
	s.mux.Handle("POST /api/v1/patch/rules", s.authenticated(s.handleCreatePatchRule))
	s.mux.Handle("PUT /api/v1/patch/rules/{id}", s.authenticated(s.handleUpdatePatchRule))
	s.mux.Handle("DELETE /api/v1/patch/rules/{id}", s.authenticated(s.handleDeletePatchRule))
	s.mux.Handle("GET /api/v1/patch/settings/reboot", s.authenticated(s.handleGetPatchReboot))
	s.mux.Handle("PUT /api/v1/patch/settings/reboot", s.authenticated(s.handleSetPatchReboot))
	s.mux.Handle("GET /api/v1/patch/settings/approval", s.authenticated(s.handleGetPatchApprovalSettings))
	s.mux.Handle("PUT /api/v1/patch/settings/approval", s.authenticated(s.handleSetPatchApprovalSettings))
	s.mux.Handle("GET /api/v1/patch/settings/general", s.authenticated(s.handleGetPatchGeneralSettings))
	s.mux.Handle("PUT /api/v1/patch/settings/general", s.authenticated(s.handleSetPatchGeneralSettings))
	s.mux.Handle("GET /api/v1/patch/controls", s.authenticated(s.handleListPatchControls))
	s.mux.Handle("POST /api/v1/patch/controls", s.authenticated(s.handleCreatePatchControl))
	s.mux.Handle("PUT /api/v1/patch/controls/{id}", s.authenticated(s.handleUpdatePatchControl))
	s.mux.Handle("POST /api/v1/patch/controls/{id}/retire", s.authenticated(s.handleRetirePatchControl))
	s.mux.Handle("GET /api/v1/patch/devices/{id}", s.authenticated(s.handlePatchDevice))
	s.mux.Handle("GET /api/v1/patch/devices/{id}/history", s.authenticated(s.handlePatchDeviceHistory))
	s.mux.Handle("POST /api/v1/patch/devices/{id}/restart", s.authenticated(s.handlePatchDeviceRestart))
	s.mux.Handle("PUT /api/v1/patch/devices/{id}/meta", s.authenticated(s.handlePatchDeviceMeta))
	s.mux.Handle("POST /api/v1/patch/devices/bulk-meta", s.authenticated(s.handlePatchDevicesBulkMeta))
	// Exceptions (G-53, G-54) and deployment prerequisites (G-52).
	s.mux.Handle("GET /api/v1/patch/exceptions", s.authenticated(s.handleListPatchExceptions))
	s.mux.Handle("POST /api/v1/patch/exceptions", s.authenticated(s.handleCreatePatchException))
	s.mux.Handle("DELETE /api/v1/patch/exceptions/{id}", s.authenticated(s.handleDeletePatchException))
	s.mux.Handle("PUT /api/v1/patch/deployments/{id}/prerequisite", s.authenticated(s.handleSetPatchPrerequisite))
	// Maintenance windows and network limits (G-50, G-51).
	s.mux.Handle("GET /api/v1/patch/maintenance-windows", s.authenticated(s.handleListMaintenanceWindows))
	s.mux.Handle("POST /api/v1/patch/maintenance-windows", s.authenticated(s.handleCreateMaintenanceWindow))
	s.mux.Handle("PUT /api/v1/patch/maintenance-windows/{id}", s.authenticated(s.handleUpdateMaintenanceWindow))
	s.mux.Handle("DELETE /api/v1/patch/maintenance-windows/{id}", s.authenticated(s.handleDeleteMaintenanceWindow))
	s.mux.Handle("GET /api/v1/patch/network-limits", s.authenticated(s.handleListNetworkLimits))
	s.mux.Handle("PUT /api/v1/patch/network-limits/fleet", s.authenticated(s.handleSetFleetNetworkLimit))
	s.mux.Handle("PUT /api/v1/patch/network-limits/sites/{site}", s.authenticated(s.handleSetSiteNetworkLimit))
	s.mux.Handle("GET /api/v1/patch/distribution-points", s.authenticated(s.handleListDistributionPoints))
	s.mux.Handle("GET /api/v1/patch/relays", s.authenticated(s.handleListPatchRelays))
	s.mux.Handle("GET /api/v1/patch/peer-sharing", s.authenticated(s.handleListPeerSharing))
	s.mux.Handle("PUT /api/v1/patch/peer-sharing/{site}", s.authenticated(s.handleSetPeerSharing))
	s.mux.Handle("DELETE /api/v1/patch/peer-sharing/{site}", s.authenticated(s.handleRemovePeerSharing))
	s.mux.Handle("PUT /api/v1/patch/relays/{device}", s.authenticated(s.handleSetPatchRelay))
	s.mux.Handle("DELETE /api/v1/patch/relays/{device}", s.authenticated(s.handleRemovePatchRelay))
	s.mux.Handle("GET /api/v1/patch/peer-cache/{site}", s.authenticated(s.handlePeerCache))
	s.mux.Handle("PUT /api/v1/patch/distribution-points/{site}", s.authenticated(s.handleSetDistributionPoint))
	s.mux.Handle("DELETE /api/v1/patch/distribution-points/{site}", s.authenticated(s.handleDeleteDistributionPoint))
	s.mux.Handle("GET /api/v1/patch/blocklist", s.authenticated(s.handleListPatchBlocks))
	s.mux.Handle("POST /api/v1/patch/packages/{id}/block", s.authenticated(s.handleBlockPatchPackage))
	s.mux.Handle("DELETE /api/v1/patch/packages/{id}/block", s.authenticated(s.handleUnblockPatchPackage))
	s.registerExpediteExecutor()
}

// patchReader is the guard of the patch reads: a member of a tenant that
// holds Patcher on a server with a patch plane.
func (s *Server) patchReader(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	tenantID, ok := s.readerTenant(w, r)
	if !ok || !s.patchConfigured(w, r) {
		return uuid.Nil, false
	}
	return tenantID, true
}

// patchWriter is the guard of a patch change.
func (s *Server) patchWriter(w http.ResponseWriter, r *http.Request, perm rbac.Permission) (tenancy.Principal, bool) {
	p, ok := s.require(w, r, perm)
	if !ok || !s.patchConfigured(w, r) {
		return tenancy.Principal{}, false
	}
	return p, true
}

func (s *Server) handlePatchCompliance(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	c, err := s.patch.Compliance(r.Context(), tenantID, r.URL.Query().Get("group"))
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, c)
}

// patchUpdatesResponse is the Patches page in one read.
type patchUpdatesResponse struct {
	patchsvc.PatchState
	KEV *patchsvc.KEVImport `json:"kev_import"`
}

func (s *Server) handlePatchUpdates(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	st, err := s.patch.PatchState(r.Context(), tenantID, r.URL.Query().Get("group"))
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	imp, err := s.patch.LatestKEVImport(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, patchUpdatesResponse{PatchState: st, KEV: imp})
}

// handlePatchRepoUpdates lists the updates the Linux machines' own package
// repositories offer, read from their local caches: what may be worth
// bringing into the internal repository.
func (s *Server) handlePatchRepoUpdates(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	ups, err := s.patch.RepoUpdates(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"updates": ups})
}

func (s *Server) handlePatchPackageMeta(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	var m patchsvc.PackageMeta
	if err := decodeJSON(w, r, &m); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	pkg, err := s.patch.SetPackageMeta(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"), m)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, pkg)
}

type patchDeferRequest struct {
	// Until is RFC 3339; empty (with clear) lifts the deferral.
	Until  string `json:"until"`
	Clear  bool   `json:"clear"`
	Reason string `json:"reason"`
}

func (s *Server) handlePatchDefer(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	var req patchDeferRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	var until time.Time
	if !req.Clear {
		t, err := time.Parse(time.RFC3339, req.Until)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "until must be an RFC 3339 time")
			return
		}
		until = t
	}
	d, err := s.patch.DeferPackage(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"), until, req.Reason)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"deferral": d})
}

// expediteParams is what an approved patch.expedite applies.
type expediteParams struct {
	PackageID string `json:"package_id"`
	Reason    string `json:"reason"`
}

// handlePatchExpedite sends a KEV patch to the fleet now. Behind change
// approval when the tenant put patch.expedite there: 202 with the request,
// and the second person's approval runs it.
func (s *Server) handlePatchExpedite(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var req patchReasonRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if strings.TrimSpace(req.Reason) == "" {
		writeError(w, r, http.StatusBadRequest, "a reason is required")
		return
	}
	id := r.PathValue("id")
	// Refuse a non-KEV patch now rather than after a second person approved.
	if err := s.patch.CheckExpedite(r.Context(), p.TenantID, id); err != nil {
		s.patchFail(w, r, err)
		return
	}
	if s.gateChange(w, r, p, store.ChangeActionPatchExpedite, expediteParams{PackageID: id, Reason: req.Reason}, req.Reason) {
		return
	}
	res, err := s.patch.Expedite(r.Context(), p.TenantID, []string{patchActor(p.Email)}, id, req.Reason)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, res)
}

// registerExpediteExecutor installs patch.expedite: an expedite that waited
// for a second person. It runs after the approval commits (it publishes
// content and opens its own transactions), with both people as approvers.
func (s *Server) registerExpediteExecutor() {
	s.changes.Register(store.ChangeActionPatchExpedite, changeapproval.Executor{
		Validate: func(raw json.RawMessage) error {
			var ep expediteParams
			if err := json.Unmarshal(raw, &ep); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			if ep.PackageID == "" || strings.TrimSpace(ep.Reason) == "" {
				return fmt.Errorf("%w: a package and a reason are required", changeapproval.ErrInvalidParams)
			}
			return nil
		},
		Apply: func(ctx context.Context, _ pgx.Tx, _ tenancy.Principal, a store.ChangeApproval) error {
			if s.patch == nil {
				return errors.New("the patch control plane is not configured")
			}
			var ep expediteParams
			if err := json.Unmarshal(a.Params, &ep); err != nil {
				return err
			}
			// Read-only: still a KEV fix that can be sent?
			if err := s.patch.CheckExpedite(ctx, a.TenantID, ep.PackageID); err != nil {
				return fmt.Errorf("%w: %v", changeapproval.ErrInvalidParams, err)
			}
			return nil
		},
		AfterCommit: func(ctx context.Context, approver tenancy.Principal, a store.ChangeApproval) error {
			var ep expediteParams
			if err := json.Unmarshal(a.Params, &ep); err != nil {
				return err
			}
			_, err := s.patch.Expedite(ctx, a.TenantID,
				[]string{patchActor(a.RequestedByEmail), patchActor(approver.Email)}, ep.PackageID,
				ep.Reason+" (change approval "+a.ID.String()+")")
			return err
		},
	})
}

type patchPullRequest struct {
	ToRing int    `json:"to_ring"`
	Reason string `json:"reason"`
}

func (s *Server) handlePatchPull(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var req patchPullRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	res, err := s.patch.PullBack(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"), req.ToRing, req.Reason)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, res)
}

func (s *Server) handleGetPatchKEV(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	imp, err := s.patch.LatestKEVImport(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"kev_import": imp})
}

// handleImportPatchKEV takes the CISA KEV JSON as the body (application/json)
// or as the "feed" file of a multipart form, the two ways the bundle upload
// takes a bundle.
func (s *Server) handleImportPatchKEV(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	body := http.MaxBytesReader(w, r.Body, patchsvc.MaxKEVBytes+1<<20)
	var src io.Reader
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch {
	case err == nil && (mt == "application/json" || mt == "application/octet-stream"):
		src = body
	case err == nil && mt == "multipart/form-data" && params["boundary"] != "":
		mr := multipart.NewReader(body, params["boundary"])
		for {
			part, perr := mr.NextPart()
			if perr != nil {
				writeError(w, r, http.StatusBadRequest, "multipart body has no \"feed\" file part")
				return
			}
			if part.FormName() == "feed" {
				src = part
				break
			}
			part.Close()
		}
	default:
		writeError(w, r, http.StatusUnsupportedMediaType, "send the KEV file as application/json or multipart/form-data")
		return
	}
	raw, err := io.ReadAll(io.LimitReader(src, patchsvc.MaxKEVBytes+1))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, r, http.StatusRequestEntityTooLarge, "the KEV file is too large")
			return
		}
		writeError(w, r, http.StatusBadRequest, "reading the KEV file failed")
		return
	}
	imp, err := s.patch.ImportKEVFrom(r.Context(), p.TenantID, patchActor(p.Email), raw,
		patchsvc.KEVSourceUpload, r.URL.Query().Get("force") == "1")
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, imp)
}

// handleFetchPatchKEV has the server fetch the KEV catalogue from cisa.gov
// over verified TLS and import it, recording the source. ?force=1 accepts a
// catalogue much smaller than the last.
func (s *Server) handleFetchPatchKEV(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	imp, err := s.patch.FetchKEV(r.Context(), p.TenantID, patchActor(p.Email), r.URL.Query().Get("force") == "1")
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, imp)
}

func (s *Server) handleImportCVEScores(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, patchsvc.MaxScoreBytes+1))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeError(w, r, http.StatusRequestEntityTooLarge, "the score file is too large")
			return
		}
		writeError(w, r, http.StatusBadRequest, "reading the score file failed")
		return
	}
	imp, err := s.patch.ImportCVEScores(r.Context(), p.TenantID, patchActor(p.Email), raw)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, imp)
}

func (s *Server) handleListPatchRules(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	rules, err := s.patch.ListRules(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"rules": rules})
}

func (s *Server) handleCreatePatchRule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	var in patchsvc.RuleInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	rule, err := s.patch.CreateRule(r.Context(), p.TenantID, patchActor(p.Email), in)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, rule)
}

func (s *Server) handleUpdatePatchRule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed rule id")
		return
	}
	var in patchsvc.RuleInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	rule, err := s.patch.UpdateRule(r.Context(), p.TenantID, patchActor(p.Email), id, in)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, rule)
}

func (s *Server) handleDeletePatchRule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed rule id")
		return
	}
	if err := s.patch.DeleteRule(r.Context(), p.TenantID, patchActor(p.Email), id); err != nil {
		s.patchFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetPatchReboot(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	rs, err := s.patch.RebootSettings(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, rs)
}

func (s *Server) handleSetPatchReboot(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var in patchsvc.RebootSettings
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	rs, err := s.patch.SetRebootSettings(r.Context(), p.TenantID, patchActor(p.Email), in)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, rs)
}

func (s *Server) handleGetPatchApprovalSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	ap, err := s.patch.ApprovalSettings(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, ap.Wire())
}

func (s *Server) handleSetPatchApprovalSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var in patchsvc.ApprovalPolicyWire
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	ap, err := s.patch.SetApprovalSettings(r.Context(), p.TenantID, patchActor(p.Email), in.ToPolicy())
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, ap.Wire())
}

func (s *Server) handleGetPatchGeneralSettings(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	ps, err := s.patch.PatchSettings(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, ps)
}

func (s *Server) handleSetPatchGeneralSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var in patchsvc.PatchSettings
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	ps, err := s.patch.SetPatchSettings(r.Context(), p.TenantID, patchActor(p.Email), in)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, ps)
}

func (s *Server) handleListPatchControls(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	cs, err := s.patch.ListControls(r.Context(), tenantID, r.URL.Query().Get("all") == "1")
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"controls": cs, "kinds": patchsvc.ControlKinds()})
}

func (s *Server) handleCreatePatchControl(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	var in patchsvc.ControlInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	c, err := s.patch.CreateControl(r.Context(), p.TenantID, patchActor(p.Email), in)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, c)
}

func (s *Server) handleUpdatePatchControl(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed control id")
		return
	}
	var in patchsvc.ControlInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	c, err := s.patch.UpdateControl(r.Context(), p.TenantID, patchActor(p.Email), id, in)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, c)
}

func (s *Server) handleRetirePatchControl(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed control id")
		return
	}
	var req patchReasonRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	c, err := s.patch.RetireControl(r.Context(), p.TenantID, patchActor(p.Email), id, req.Reason)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, c)
}

func (s *Server) handlePatchDevice(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}
	st, err := s.patch.DeviceStatus(r.Context(), tenantID, id.String())
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, st)
}

// Maintenance window handlers (G-50).

type maintenanceWindowRequest struct {
	Name           string     `json:"name"`
	GroupID        *uuid.UUID `json:"group_id,omitempty"`
	Days           []string   `json:"days"`
	WindowStart    string     `json:"window_start"`
	WindowEnd      string     `json:"window_end"`
	Timezone       string     `json:"timezone"`
	RestartAllowed bool       `json:"restart_allowed"`
}

func (s *Server) handleListMaintenanceWindows(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	windows, err := s.patch.ListMaintenanceWindows(r.Context(), tenantID, nil)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"windows": windows})
}

func (s *Server) handleCreateMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var req maintenanceWindowRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	mw, err := s.patch.CreateMaintenanceWindow(r.Context(), p.TenantID, patchActor(p.Email), patchsvc.MaintenanceWindow{
		GroupID:        req.GroupID,
		Name:           req.Name,
		Days:           req.Days,
		WindowStart:    req.WindowStart,
		WindowEnd:      req.WindowEnd,
		Timezone:       req.Timezone,
		RestartAllowed: req.RestartAllowed,
	})
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, mw)
}

func (s *Server) handleUpdateMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed window id")
		return
	}
	var req maintenanceWindowRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	mw, err := s.patch.UpdateMaintenanceWindow(r.Context(), p.TenantID, patchActor(p.Email), id, patchsvc.MaintenanceWindow{
		GroupID:        req.GroupID,
		Name:           req.Name,
		Days:           req.Days,
		WindowStart:    req.WindowStart,
		WindowEnd:      req.WindowEnd,
		Timezone:       req.Timezone,
		RestartAllowed: req.RestartAllowed,
	})
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, mw)
}

func (s *Server) handleDeleteMaintenanceWindow(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed window id")
		return
	}
	if err := s.patch.DeleteMaintenanceWindow(r.Context(), p.TenantID, patchActor(p.Email), id); err != nil {
		s.patchFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Network-limit handlers (G-51).

type networkLimitRequest struct {
	Site            string `json:"site,omitempty"`
	DownloadCapKbps int    `json:"download_cap_kbps"`
	SpeedLimitKbps  int    `json:"speed_limit_kbps"`
	OverrideParent  bool   `json:"override_parent"`
}

func (s *Server) handleListNetworkLimits(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	fleetCap, err := s.patch.FleetDownloadCap(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	siteParam := r.URL.Query().Get("site")
	var sites []patchsvc.NetworkLimit
	if siteParam != "" {
		nl, err := s.patch.SiteLimit(r.Context(), tenantID, siteParam)
		if err == nil {
			sites = append(sites, nl)
		}
	} else {
		sites, err = s.patch.ListNetworkLimits(r.Context(), tenantID)
		if err != nil {
			s.patchFail(w, r, err)
			return
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"fleet_download_cap_kbps": fleetCap,
		"sites":                   sites,
	})
}

func (s *Server) handleSetFleetNetworkLimit(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var req networkLimitRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	nl, err := s.patch.SetFleetDownloadCap(r.Context(), p.TenantID, patchActor(p.Email), req.DownloadCapKbps)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, nl)
}

func (s *Server) handleSetSiteNetworkLimit(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	site := r.PathValue("site")
	var req networkLimitRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	nl, err := s.patch.SetSiteLimit(r.Context(), p.TenantID, patchActor(p.Email), site, req.DownloadCapKbps, req.SpeedLimitKbps, req.OverrideParent)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, nl)
}

func (s *Server) handleListPatchBlocks(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	rows, err := s.patch.Blocks(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"blocked": rows})
}

func (s *Server) handleBlockPatchPackage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var req struct {
		Reason    string `json:"reason"`
		Uninstall bool   `json:"uninstall"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	out, err := s.patch.BlockPackage(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id"), req.Reason, req.Uninstall)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

func (s *Server) handleUnblockPatchPackage(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	if err := s.patch.UnblockPackage(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id")); err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"blocked": false})
}

func (s *Server) handleListDistributionPoints(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	out, err := s.patch.ListDistributionPoints(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	if out == nil {
		out = []patchsvc.DistributionPoint{}
	}
	writeJSON(w, r, http.StatusOK, out)
}

func (s *Server) handlePeerCache(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	site := r.PathValue("site")
	sites, err := s.db.PeerSharingSites(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	for _, ps := range sites {
		if ps.Site == site {
			writeJSON(w, r, http.StatusOK, map[string]any{
				"measured": true, "enabled": true, "port": ps.Port, "cache_mb": ps.CacheMB,
				"reason": "devices at this site share the packages they have downloaded with each other",
			})
			return
		}
	}
	n, err := s.patch.DistributionFetches(r.Context(), tenantID, site)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	measured, enabled, reason := patchsvc.PeerCache(n)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"fetches": n, "measured": measured, "enabled": enabled, "reason": reason,
	})
}

func (s *Server) handleDeleteDistributionPoint(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	if err := s.patch.DeleteDistributionPoint(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("site")); err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": true})
}

func (s *Server) handleSetDistributionPoint(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var req struct {
		BaseURL string `json:"base_url"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	dp, err := s.patch.SetDistributionPoint(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("site"), req.BaseURL)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, dp)
}

// --- Endpoint history, remote restart, metadata, exceptions, prerequisites --

func (s *Server) handlePatchDeviceHistory(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}
	if r.URL.Query().Get("format") == "csv" {
		csvBytes, err := s.patch.EndpointHistoryCSV(r.Context(), tenantID, id.String())
		if err != nil {
			s.patchFail(w, r, err)
			return
		}
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="patch-history-%s.csv"`, id.String()))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(csvBytes)
		return
	}
	entries, err := s.patch.ListEndpointHistory(r.Context(), tenantID, id.String(), 200)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"history": entries})
}

func (s *Server) handlePatchDeviceRestart(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}
	var req patchReasonRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	at, err := s.patch.RequestDeviceRestart(r.Context(), p.TenantID, patchActor(p.Email), id.String(), req.Reason)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"requested_at": at})
}

func (s *Server) handlePatchDeviceMeta(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed device id")
		return
	}
	var in patchsvc.EndpointMetaInput
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	n, err := s.patch.BulkUpdateEndpointMeta(r.Context(), p.TenantID, patchActor(p.Email), []string{id.String()}, in)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"updated": n})
}

type bulkEndpointMetaRequest struct {
	EndpointIDs []string `json:"endpoint_ids"`
	Site        *string  `json:"site,omitempty"`
	Owner       *string  `json:"owner,omitempty"`
	Criticality *string  `json:"criticality,omitempty"`
}

func (s *Server) handlePatchDevicesBulkMeta(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var req bulkEndpointMetaRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	n, err := s.patch.BulkUpdateEndpointMeta(r.Context(), p.TenantID, patchActor(p.Email), req.EndpointIDs, patchsvc.EndpointMetaInput{
		Site: req.Site, Owner: req.Owner, Criticality: req.Criticality,
	})
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"updated": n})
}

type patchExceptionRequest struct {
	Scope             string `json:"scope"`
	EndpointID        string `json:"endpoint_id,omitempty"`
	GroupID           string `json:"group_id,omitempty"`
	PackageID         string `json:"package_id"`
	Owner             string `json:"owner"`
	Reason            string `json:"reason"`
	ExpiresAt         string `json:"expires_at"`
	ReinstallOnExpiry bool   `json:"reinstall_on_expiry"`
}

func (s *Server) handleListPatchExceptions(w http.ResponseWriter, r *http.Request) {
	tenantID, ok := s.patchReader(w, r)
	if !ok {
		return
	}
	ex, err := s.patch.ListExceptions(r.Context(), tenantID)
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"exceptions": ex})
}

func (s *Server) handleCreatePatchException(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	var req patchExceptionRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	exp, err := time.Parse(time.RFC3339, req.ExpiresAt)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "expires_at must be RFC 3339")
		return
	}
	ex, err := s.patch.CreateException(r.Context(), p.TenantID, patchActor(p.Email), patchsvc.PatchExceptionInput{
		Scope:             req.Scope,
		EndpointID:        req.EndpointID,
		GroupID:           req.GroupID,
		PackageID:         req.PackageID,
		Owner:             req.Owner,
		Reason:            req.Reason,
		ExpiresAt:         exp,
		ReinstallOnExpiry: req.ReinstallOnExpiry,
	})
	if err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, ex)
}

func (s *Server) handleDeletePatchException(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	if err := s.patch.DeleteException(r.Context(), p.TenantID, patchActor(p.Email), r.PathValue("id")); err != nil {
		s.patchFail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleSetPatchPrerequisite(w http.ResponseWriter, r *http.Request) {
	p, ok := s.patchWriter(w, r, rbac.PatchDeploy)
	if !ok {
		return
	}
	var body struct {
		PrerequisiteDeploymentID string `json:"prerequisite_deployment_id"`
	}
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if err := s.patch.SetPrerequisite(r.Context(), p.TenantID, r.PathValue("id"), body.PrerequisiteDeploymentID); err != nil {
		s.patchFail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]string{"ok": "updated"})
}
