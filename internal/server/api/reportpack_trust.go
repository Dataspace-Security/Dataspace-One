package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// The report-pack trust chain (R2): the deployment's signing key (G-83),
// reviewer attestation (G-85) and named report profiles with a versioned
// history (G-87). They ride on the existing report-pack routes the way
// p8_reportpacks.go rides on them.
//
// Who may do what:
//   - the signing key is public material -- the same key the agent fleet
//     pins to verify patch tickets -- so any auditor-role reader gets it;
//   - attesting a pack is the reviewer's own named stance, owner/admin/
//     auditor may record theirs, and the row is who signed it;
//   - profiles are saved answers to "which frameworks, which period":
//     reads go to the auditor role like the pack history, writes need
//     admin, like the schedules that use them.
//
// Every mutation is audited: attestation in the store's own transaction
// (the row and the audit commit together), profiles through auditOn like
// the schedule handlers.

func (s *Server) p8ReportPackTrustRoutes() {
	s.mux.Handle("GET /api/v1/report-packs/signing-key", s.authenticated(s.handleReportPackSigningKey))
	s.mux.Handle("POST /api/v1/report-packs/{id}/attest", s.authenticated(s.handleAttestReportPack))
	s.mux.Handle("GET /api/v1/report-packs/{id}/attestations", s.authenticated(s.handleListReportPackAttestations))
	s.mux.Handle("GET /api/v1/report-profiles", s.authenticated(s.handleListReportProfiles))
	s.mux.Handle("POST /api/v1/report-profiles", s.authenticated(s.handleCreateReportProfile))
	s.mux.Handle("GET /api/v1/report-profiles/{id}", s.authenticated(s.handleGetReportProfile))
	s.mux.Handle("PUT /api/v1/report-profiles/{id}", s.authenticated(s.handleUpdateReportProfile))
	s.mux.Handle("DELETE /api/v1/report-profiles/{id}", s.authenticated(s.handleDeleteReportProfile))
	s.mux.Handle("GET /api/v1/report-profiles/{id}/versions", s.authenticated(s.handleListReportProfileVersions))
}

// handleReportPackSigningKey hands out the deployment's pack-signing
// identity: the key's id and its public half, the material a recipient of
// a pack needs to verify it offline (dssonectl verify-report). No secret
// crosses this endpoint; an unsigned deployment reports so rather than 500.
//
// GET /api/v1/report-packs/signing-key → {signed, key_id?, public_key?}
func (s *Server) handleReportPackSigningKey(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.requireAuditor(w, r); !ok {
		return
	}
	if !s.reportPacksOr503(w, r) {
		return
	}
	keyID, publicB64, ok := s.reportPacks.SigningKey()
	if !ok {
		writeJSON(w, r, http.StatusOK, map[string]any{
			"signed": false,
			"note":   "this deployment has no patch signing key loaded; generated packs are unsigned, their SHA-256 stands alone",
		})
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"signed":            true,
		"key_id":            keyID,
		"public_key":        publicB64,
		"public_key_format": "base64-raw-ed25519",
	})
}

type attestReportPackRequest struct {
	Status string `json:"status"`
	Note   string `json:"note"`
}

// handleAttestReportPack records the caller's stance on one pack: a
// reviewer says "I have reviewed this" (attested) or "I have not assessed
// it" (not_assessed). Re-attesting replaces the reviewer's row, so a
// pack's posture is always its most recent -- the table's unique
// (tenant, pack, reviewer) is the whole design. A purged pack is a 404.
//
// POST /api/v1/report-packs/{id}/attest  {"status": "attested", "note": "..."}
func (s *Server) handleAttestReportPack(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	var req attestReportPackRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	req.Status = strings.ToLower(strings.TrimSpace(req.Status))
	switch req.Status {
	case store.AttestationAttested, store.AttestationNotAssessed:
	default:
		writeError(w, r, http.StatusBadRequest, `status must be "attested" or "not_assessed"`)
		return
	}
	if len([]rune(req.Note)) > 1000 {
		writeError(w, r, http.StatusBadRequest, "note is at most 1000 characters")
		return
	}
	entry := s.p8AuditEntry(r, p, "report_pack.attest", "report_pack", id.String(), map[string]any{
		"status": req.Status, "note": req.Note,
	}, nil, nil)
	att, err := s.db.AttestReportPack(r.Context(), p.TenantID, id, p.UserID, req.Status, req.Note, entry)
	if errors.Is(err, store.ErrAttestationPackNotFound) {
		writeError(w, r, http.StatusNotFound, "no such report pack")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, att)
}

// handleListReportPackAttestations lists a pack's recorded stances, most
// recent first; a pack nobody has assessed returns an empty list, which is
// the point -- absence is never read as approval.
//
// GET /api/v1/report-packs/{id}/attestations
func (s *Server) handleListReportPackAttestations(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	atts, err := s.db.ListReportPackAttestations(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrAttestationPackNotFound) {
		writeError(w, r, http.StatusNotFound, "no such report pack")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"attestations": atts})
}

// --- Report profiles (G-87) ---------------------------------------------------

// reportProfileRequest is a saved report configuration. Config is
// free-form JSON the profile's consumer (the generate route, a schedule,
// or the console) understands: frameworks, period, format, redaction. The
// server stores it byte for byte and versions it; it does not interpret
// it, so a profile outlives the shape it names.
type reportProfileRequest struct {
	Name   string          `json:"name"`
	Config json.RawMessage `json:"config"`
}

// handleListReportProfiles lists the tenant's saved report configurations,
// oldest first, each with its current version.
//
// GET /api/v1/report-profiles
func (s *Server) handleListReportProfiles(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	profiles, err := s.db.ListReportProfiles(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"profiles": profiles})
}

// handleCreateReportProfile stores a new profile at version 1.
//
// POST /api/v1/report-profiles  {"name": "Quarterly SOC 2", "config": {...}}
func (s *Server) handleCreateReportProfile(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req reportProfileRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	req.Name = strings.Join(strings.Fields(req.Name), " ")
	if req.Name == "" || len([]rune(req.Name)) > 120 {
		writeError(w, r, http.StatusBadRequest, "name is required (at most 120 characters)")
		return
	}
	config := normalizeProfileConfig(req.Config)
	prof, err := s.db.CreateReportProfile(r.Context(), store.ReportProfile{
		TenantID: p.TenantID, Name: req.Name, Config: config, CreatedBy: p.Email, UpdatedBy: p.Email,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "report_profile.create", "report_profile", prof.ID.String(),
		profileAuditDetail(prof, nil))
	writeJSON(w, r, http.StatusCreated, prof)
}

// handleGetReportProfile reads one saved configuration.
//
// GET /api/v1/report-profiles/{id}
func (s *Server) handleGetReportProfile(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	prof, err := s.db.GetReportProfile(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrReportProfileNotFound) {
		writeError(w, r, http.StatusNotFound, "no such report profile")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, prof)
}

// handleUpdateReportProfile changes a profile's name and/or configuration.
// A configuration change supersedes: the previous one is recorded in the
// version history and the version number moves up, so a pack generated
// "from profile S1, version 3" can be read back exactly. A rename with an
// unchanged configuration does not bump a version -- the numbers track
// the configuration, not the label.
//
// PUT /api/v1/report-profiles/{id}  {"name"?: "...", "config"?: {...}}
func (s *Server) handleUpdateReportProfile(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	var req reportProfileRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	req.Name = strings.Join(strings.Fields(req.Name), " ")
	if req.Name != "" && len([]rune(req.Name)) > 120 {
		writeError(w, r, http.StatusBadRequest, "name is at most 120 characters")
		return
	}
	config := normalizeProfileConfig(req.Config)
	// An absent config leaves the current one in place; the store's
	// null-check does that. A present config that is structurally
	// identical does not bump the version either.
	prof, err := s.db.UpdateReportProfile(r.Context(), store.ReportProfile{
		ID: id, TenantID: p.TenantID, Name: req.Name, Config: config, UpdatedBy: p.Email,
	})
	if errors.Is(err, store.ErrReportProfileNotFound) {
		writeError(w, r, http.StatusNotFound, "no such report profile")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "report_profile.update", "report_profile", id.String(),
		profileAuditDetail(prof, map[string]any{"config": req.Config != nil}))
	writeJSON(w, r, http.StatusOK, prof)
}

// handleDeleteReportProfile removes a profile and its version history.
// Packs it generated keep their own records.
//
// DELETE /api/v1/report-profiles/{id}
func (s *Server) handleDeleteReportProfile(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	cur, err := s.db.GetReportProfile(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrReportProfileNotFound) {
		writeError(w, r, http.StatusNotFound, "no such report profile")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.DeleteReportProfile(r.Context(), p.TenantID, id); err != nil {
		if errors.Is(err, store.ErrReportProfileNotFound) {
			writeError(w, r, http.StatusNotFound, "no such report profile")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "report_profile.delete", "report_profile", id.String(),
		profileAuditDetail(cur, nil))
	w.WriteHeader(http.StatusNoContent)
}

// handleListReportProfileVersions returns the superseded configurations of
// a profile, oldest first; a profile that has never changed has none.
//
// GET /api/v1/report-profiles/{id}/versions
func (s *Server) handleListReportProfileVersions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	vers, err := s.db.ReportProfileVersions(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrReportProfileNotFound) {
		writeError(w, r, http.StatusNotFound, "no such report profile")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"versions": vers})
}

// normalizeProfileConfig accepts an empty config as the documented default
// ({}) and refuses non-objects: a profile that is not a JSON object cannot
// be a configuration.
func normalizeProfileConfig(c json.RawMessage) json.RawMessage {
	if len(c) == 0 {
		return json.RawMessage(`{}`)
	}
	var v any
	if err := json.Unmarshal(c, &v); err != nil {
		return json.RawMessage(`{}`)
	}
	if _, isObj := v.(map[string]any); !isObj {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(c)
}

func profileAuditDetail(p store.ReportProfile, extra map[string]any) map[string]any {
	detail := map[string]any{"name": p.Name, "version": p.Version, "config": p.Config}
	for k, v := range extra {
		detail[k] = v
	}
	return detail
}
