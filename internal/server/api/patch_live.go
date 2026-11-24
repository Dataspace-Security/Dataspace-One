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
	s.mux.Handle("PUT /api/v1/patch/packages/{id}/meta", s.authenticated(s.handlePatchPackageMeta))
	s.mux.Handle("POST /api/v1/patch/packages/{id}/defer", s.authenticated(s.handlePatchDefer))
	s.mux.Handle("POST /api/v1/patch/packages/{id}/expedite", s.authenticated(s.handlePatchExpedite))
	s.mux.Handle("POST /api/v1/patch/deployments/{id}/pull", s.authenticated(s.handlePatchPull))
	s.mux.Handle("GET /api/v1/patch/kev", s.authenticated(s.handleGetPatchKEV))
	s.mux.Handle("POST /api/v1/patch/kev", s.authenticated(s.handleImportPatchKEV))
	s.mux.Handle("GET /api/v1/patch/rules", s.authenticated(s.handleListPatchRules))
	s.mux.Handle("POST /api/v1/patch/rules", s.authenticated(s.handleCreatePatchRule))
	s.mux.Handle("PUT /api/v1/patch/rules/{id}", s.authenticated(s.handleUpdatePatchRule))
	s.mux.Handle("DELETE /api/v1/patch/rules/{id}", s.authenticated(s.handleDeletePatchRule))
	s.mux.Handle("GET /api/v1/patch/settings/reboot", s.authenticated(s.handleGetPatchReboot))
	s.mux.Handle("PUT /api/v1/patch/settings/reboot", s.authenticated(s.handleSetPatchReboot))
	s.mux.Handle("GET /api/v1/patch/controls", s.authenticated(s.handleListPatchControls))
	s.mux.Handle("POST /api/v1/patch/controls", s.authenticated(s.handleCreatePatchControl))
	s.mux.Handle("PUT /api/v1/patch/controls/{id}", s.authenticated(s.handleUpdatePatchControl))
	s.mux.Handle("POST /api/v1/patch/controls/{id}/retire", s.authenticated(s.handleRetirePatchControl))
	s.mux.Handle("GET /api/v1/patch/devices/{id}", s.authenticated(s.handlePatchDevice))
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
	imp, err := s.patch.ImportKEV(r.Context(), p.TenantID, patchActor(p.Email), raw)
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
