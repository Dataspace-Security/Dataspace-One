package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/acqpolicy"
	patchsvc "github.com/dataspace-security/dssone/internal/server/patch"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// patchImportRoutes registers acquisition, import, library and intel endpoints.
func (s *Server) patchImportRoutes() {
	// patchConfigured writes an HTTP error. Calling it with no request panics
	// on every server that does not have the patch add-on.
	if s.patch == nil {
		return
	}

	// Bundle upload / import.
	s.mux.Handle("POST /api/v1/admin/patch/import", s.authenticated(s.handleAdminPatchImport))
	s.mux.Handle("GET /api/v1/admin/patch/imports", s.authenticated(s.handleAdminPatchImports))
	s.mux.Handle("GET /api/v1/admin/patch/imports/receipts", s.authenticated(s.handleAdminPatchReceipts))
	s.mux.Handle("POST /api/v1/admin/patch/imports/reconcile", s.authenticated(s.handleAdminPatchReconcile))
	s.mux.Handle("GET /api/v1/admin/patch/evidence", s.authenticated(s.handleAdminPatchEvidence))

	// Library.
	s.mux.Handle("GET /api/v1/admin/patch/library", s.authenticated(s.handleAdminPatchLibrary))
	s.mux.Handle("POST /api/v1/admin/patch/library/import", s.authenticated(s.handleAdminPatchLibraryImport))
	s.mux.Handle("GET /api/v1/admin/patch/library/tags", s.authenticated(s.handleAdminPatchLibraryTags))
	s.mux.Handle("POST /api/v1/admin/patch/library/tags", s.authenticated(s.handleAdminPatchLibraryTagAdd))

	// Acquisition requests.
	s.mux.Handle("GET /api/v1/admin/patch/requests", s.authenticated(s.handleAdminPatchRequests))
	s.mux.Handle("POST /api/v1/admin/patch/requests", s.authenticated(s.handleAdminPatchRequestCreate))
	s.mux.Handle("POST /api/v1/admin/patch/requests/{id}/approve", s.authenticated(s.handleAdminPatchRequestApprove))
	s.mux.Handle("POST /api/v1/admin/patch/requests/{id}/fulfill", s.authenticated(s.handleAdminPatchRequestFulfill))
	s.mux.Handle("POST /api/v1/admin/patch/requests/{id}/cancel", s.authenticated(s.handleAdminPatchRequestCancel))

	// Auto-download policy (A3, G-30) and acquisition status reports (A4, G-37).
	s.mux.Handle("GET /api/v1/admin/patch/acquisition-policy", s.authenticated(s.handleGetAcqPolicy))
	s.mux.Handle("PUT /api/v1/admin/patch/acquisition-policy", s.authenticated(s.handleSetAcqPolicy))
	s.mux.Handle("POST /api/v1/admin/patch/acquisition-policy/approve", s.authenticated(s.handleApproveAcqPolicy))
	s.mux.Handle("POST /api/v1/admin/patch/acquisition-policy/reject", s.authenticated(s.handleRejectAcqPolicy))
	s.mux.Handle("POST /api/v1/admin/patch/acquisition-policy/run-now", s.authenticated(s.handleRunNowAcqPolicy))
	s.mux.Handle("GET /api/v1/admin/patch/acquisition-reports", s.authenticated(s.handleListAcqReports))
	s.mux.Handle("POST /api/v1/admin/patch/acquisition-reports", s.authenticated(s.handleIngestAcqReport))
}

// handleAdminPatchImport accepts a .pmb bundle upload and returns the
// validated/rejected bundle.
func (s *Server) handleAdminPatchImport(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	// Delegate to the existing upload handler by reusing its logic.
	s.handleUploadPatchBundle(w, r)
}

// handleAdminPatchImports lists import bundles.
func (s *Server) handleAdminPatchImports(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	bundles, err := s.patch.ListBundles(r.Context(), tenantID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "list bundles: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"bundles": bundles,
		"total":   len(bundles),
	})
}

// handleAdminPatchReceipts lists transfer receipts.
func (s *Server) handleAdminPatchReceipts(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	var receipts []patchsvc.TransferReceipt
	if err := s.db.InTenant(r.Context(), tenantID, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			select id, file_name, file_sha256, size, adapter, sent_at,
				received_at, key_id, signature_ok, bundle_id
			from patch_transfer_receipts order by received_at desc`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var rc patchsvc.TransferReceipt
			if err := rows.Scan(&rc.ID, &rc.FileName, &rc.FileSHA256,
				&rc.Size, &rc.Adapter, &rc.SentAt, &rc.ReceivedAt, &rc.KeyID,
				&rc.SignatureOK, &rc.BundleID); err != nil {
				return err
			}
			receipts = append(receipts, rc)
		}
		return rows.Err()
	}); err != nil {
		writeError(w, r, http.StatusInternalServerError, "list receipts: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"receipts": receipts,
		"total":    len(receipts),
	})
}

// handleAdminPatchReconcile runs receipt-to-bundle reconciliation.
func (s *Server) handleAdminPatchReconcile(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	rec, err := s.patch.ReconcileTransfers(r.Context(), tenantID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "reconcile: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, rec)
}

// handleAdminPatchEvidence lists evidence records.
func (s *Server) handleAdminPatchEvidence(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	recs, err := s.patch.ListEvidence(r.Context(), tenantID, patchsvc.EvidenceType(r.URL.Query().Get("type")))
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "list evidence: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"records": recs,
		"total":   len(recs),
	})
}

// handleAdminPatchLibrary lists library entries.
func (s *Server) handleAdminPatchLibrary(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	query := r.URL.Query().Get("q")
	entries, err := s.patch.ListLibrary(r.Context(), tenantID, "", query)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "list library: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"entries": entries,
		"total":   len(entries),
	})
}

// handleAdminPatchLibraryImport imports a winget manifest into the Library.
func (s *Server) handleAdminPatchLibraryImport(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	ctx := r.Context()
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	if _, ok := s.require(w, r, rbac.PatchIntake); !ok {
		return
	}
	var req struct {
		WingetID     string                      `json:"winget_id"`
		Version      string                      `json:"version"`
		Publisher    string                      `json:"publisher"`
		Description  string                      `json:"description"`
		License      string                      `json:"license,omitempty"`
		Homepage     string                      `json:"homepage,omitempty"`
		PublisherURL string                      `json:"publisher_url,omitempty"`
		Installers   []patchsvc.LibraryInstaller `json:"installers"`
		ResolvedAt   string                      `json:"resolved_at,omitempty"`
		Importable   string                      `json:"importable,omitempty"`
		ImportReason string                      `json:"import_reason,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		// Try multipart manifest.
		if !strings.Contains(r.Header.Get("Content-Type"), "multipart") {
			writeError(w, r, http.StatusBadRequest, "invalid body")
			return
		}
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			writeError(w, r, http.StatusBadRequest, "parse multipart: "+err.Error())
			return
		}
		f, _, err := r.FormFile("manifest")
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "manifest field required")
			return
		}
		defer f.Close()
		b, _ := io.ReadAll(f)
		var resolved struct {
			ID         string                      `json:"id"`
			Version    string                      `json:"version"`
			Publisher  string                      `json:"publisher"`
			ResolvedAt string                      `json:"resolved_at"`
			Installers []patchsvc.LibraryInstaller `json:"installers"`
		}
		if err := json.Unmarshal(b, &resolved); err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid manifest: "+err.Error())
			return
		}
		req.WingetID = resolved.ID
		req.Version = resolved.Version
		req.Publisher = resolved.Publisher
		req.ResolvedAt = resolved.ResolvedAt
		req.Installers = resolved.Installers
	}

	if req.WingetID == "" || req.Version == "" {
		writeError(w, r, http.StatusBadRequest, "winget_id and version are required")
		return
	}

	entry, err := s.patch.UpsertLibraryEntry(ctx, tenantID, patchsvc.LibraryEntry{
		WingetID:     req.WingetID,
		Version:      req.Version,
		Publisher:    req.Publisher,
		Description:  req.Description,
		License:      req.License,
		Homepage:     req.Homepage,
		PublisherURL: req.PublisherURL,
		Installers:   req.Installers,
		ResolvedAt:   req.ResolvedAt,
		Importable:   req.Importable,
		ImportReason: req.ImportReason,
	})
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "upsert library: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusCreated, entry)
}

// handleAdminPatchLibraryTags lists tags for a library entry.
func (s *Server) handleAdminPatchLibraryTags(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	wingetID := r.URL.Query().Get("winget_id")
	version := r.URL.Query().Get("version")
	if wingetID == "" || version == "" {
		writeError(w, r, http.StatusBadRequest, "winget_id and version are required")
		return
	}
	tags, err := s.patch.ListLibraryTags(r.Context(), tenantID, wingetID, version)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "list tags: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"tags":       tags,
		"package_id": wingetID + "@" + version,
	})
}

// handleAdminPatchLibraryTagAdd attaches a tag to a library entry.
func (s *Server) handleAdminPatchLibraryTagAdd(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	ctx := r.Context()
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	p, ok := s.require(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	actorEmail := p.Email
	var req struct {
		WingetID string `json:"winget_id"`
		Version  string `json:"version"`
		Tag      string `json:"tag"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid body")
		return
	}
	if req.Tag == "" || req.WingetID == "" || req.Version == "" {
		writeError(w, r, http.StatusBadRequest, "winget_id, version and tag are required")
		return
	}
	tag, err := s.patch.AddLibraryTag(ctx, tenantID, actorEmail, req.WingetID, req.Version, req.Tag)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "add tag: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, tag)
}

// handleAdminPatchIntel lists intel snapshots.
func (s *Server) handleAdminPatchIntel(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	snapshots, err := s.patch.LatestIntelSnapshot(r.Context(), tenantID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "intel: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"snapshot": snapshots,
	})
}

// handleAdminPatchRequests lists acquisition requests.
func (s *Server) handleAdminPatchRequests(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	state := patchsvc.AcqRequestState(r.URL.Query().Get("state"))
	reqs, err := s.patch.ListAcquisitionRequests(r.Context(), tenantID, state)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "list requests: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"requests": reqs,
		"total":    len(reqs),
	})
}

// handleAdminPatchRequestCreate submits a new acquisition request.
func (s *Server) handleAdminPatchRequestCreate(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	ctx := r.Context()
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	p, ok := s.require(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	actorEmail := p.Email
	var req struct {
		Apps             []patchsvc.AcqApp `json:"apps"`
		KBs              []patchsvc.AcqKB  `json:"kbs"`
		IntelGeneratedAt string            `json:"intel_generated_at,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid body")
		return
	}
	out, err := s.patch.SubmitAcquisitionRequest(ctx, tenantID, actorEmail, "web-"+uuid.New().String()[:8], req.Apps, req.KBs, req.IntelGeneratedAt)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "create request: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusCreated, out)
}

// handleAdminPatchRequestApprove approves an acquisition request.
func (s *Server) handleAdminPatchRequestApprove(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	ctx := r.Context()
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	p, ok := s.require(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	actorEmail := p.Email
	reqID := pathParam(r, "id")
	out, err := s.patch.ApproveAcquisitionRequest(ctx, tenantID, actorEmail, reqID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "approve: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

// handleAdminPatchRequestFulfill fulfills an approved request.
func (s *Server) handleAdminPatchRequestFulfill(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	ctx := r.Context()
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	p, ok := s.require(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	actorEmail := p.Email
	reqID := pathParam(r, "id")
	var req struct {
		BundleID string `json:"bundle_id,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid body")
		return
	}
	_ = req.BundleID
	out, err := s.patch.FulfillAcquisitionRequest(ctx, tenantID, actorEmail, reqID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "fulfill: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

// handleAdminPatchRequestCancel cancels a pending or approved request.
func (s *Server) handleAdminPatchRequestCancel(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	ctx := r.Context()
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	p, ok := s.require(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	actorEmail := p.Email
	reqID := pathParam(r, "id")
	var req struct {
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid body")
		return
	}
	out, err := s.patch.CancelAcquisitionRequest(ctx, tenantID, actorEmail, reqID, req.Reason)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "cancel: "+err.Error())
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

// pathParam returns a URL path variable by name, falling back to the query
// string so the same helper works when a route uses a param and a caller
// passes it as ?id= for convenience during QA.
func pathParam(r *http.Request, name string) string {
	v := r.PathValue(name)
	if v != "" {
		return v
	}
	return r.URL.Query().Get(name)
}

// --- Auto-download policy (G-30) & acquisition status reports (G-37) ---

func (s *Server) handleGetAcqPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	st, err := s.patch.GetAcquisitionPolicy(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, st)
}

func (s *Server) handleSetAcqPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	p, ok := s.require(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	var req struct {
		Policy           acqpolicy.Policy `json:"policy"`
		Reason           string           `json:"reason"`
		RequireTwoPerson bool             `json:"require_two_person"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid body")
		return
	}
	st, err := s.patch.SetAcquisitionPolicy(r.Context(), tenantID, p.Email, req.Reason, req.Policy, req.RequireTwoPerson)
	if err != nil {
		if errors.Is(err, patchsvc.ErrInvalid) {
			writeError(w, r, http.StatusBadRequest, patchErrText(err))
			return
		}
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, st)
}

func (s *Server) handleApproveAcqPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	p, ok := s.require(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	var req struct {
		PendingID string `json:"pending_id"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid body")
		return
	}
	pid, err := uuid.Parse(req.PendingID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid pending_id")
		return
	}
	st, err := s.patch.ApproveAcquisitionPolicy(r.Context(), tenantID, pid, p.Email)
	if err != nil {
		switch {
		case errors.Is(err, patchsvc.ErrNotFound):
			writeError(w, r, http.StatusNotFound, patchErrText(err))
		case errors.Is(err, patchsvc.ErrForbidden):
			writeError(w, r, http.StatusForbidden, patchErrText(err))
		case errors.Is(err, patchsvc.ErrConflict):
			writeError(w, r, http.StatusConflict, patchErrText(err))
		default:
			s.fail(w, r, err)
		}
		return
	}
	writeJSON(w, r, http.StatusOK, st)
}

func (s *Server) handleRejectAcqPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	p, ok := s.require(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	var req struct {
		PendingID string `json:"pending_id"`
		Reason    string `json:"reason"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid body")
		return
	}
	pid, err := uuid.Parse(req.PendingID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid pending_id")
		return
	}
	if err := s.patch.RejectAcquisitionPolicy(r.Context(), tenantID, pid, p.Email, req.Reason); err != nil {
		if errors.Is(err, patchsvc.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, patchErrText(err))
			return
		}
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]string{"status": "rejected"})
}

// acquisitionRunNowTimeout bounds one system-wide acquisition pass started
// from the console's Run now.
const acquisitionRunNowTimeout = 10 * time.Minute

func (s *Server) handleRunNowAcqPolicy(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	p, ok := s.require(w, r, rbac.PatchApprove)
	if !ok {
		return
	}
	st, err := s.patch.RequestAcquisitionRunNow(r.Context(), tenantID, p.Email)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	go func() {
		// The pass outlives this request but not the server: it derives from
		// the server's lifetime context and is bounded per pass.
		ctx, cancel := context.WithTimeout(s.baseCtx, acquisitionRunNowTimeout)
		defer cancel()
		if err := s.patch.RunAcquisitionPass(ctx); err != nil {
			s.log.Warn("acquisition run-now pass failed", "err", err)
		}
	}()
	writeJSON(w, r, http.StatusOK, st)
}

func (s *Server) handleListAcqReports(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	reports, stale, err := s.patch.ListAcquisitionReports(r.Context(), tenantID, 25)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"reports": reports,
		"stale":   stale,
	})
}

func (s *Server) handleIngestAcqReport(w http.ResponseWriter, r *http.Request) {
	if !s.patchConfigured(w, r) {
		return
	}
	tenantID, ok := s.readerTenant(w, r)
	if !ok {
		return
	}
	p, ok := s.require(w, r, rbac.PatchIntake)
	if !ok {
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "read body failed")
		return
	}
	rec, err := s.patch.IngestAcquisitionStatus(r.Context(), tenantID, p.Email, raw)
	if err != nil {
		if errors.Is(err, patchsvc.ErrInvalid) || errors.Is(err, patchsvc.ErrForbidden) {
			writeError(w, r, http.StatusBadRequest, patchErrText(err))
			return
		}
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusCreated, rec)
}
