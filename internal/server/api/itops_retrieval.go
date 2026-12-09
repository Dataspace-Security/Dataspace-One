package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/itops"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// File retrieval, tied to an incident.
//
//	GET  /api/v1/incidents/{id}/retrievals   the incident's retrievals, and the files its events name
//	POST /api/v1/incidents/{id}/retrievals   ask the device for one: event_id, reason (file.retrieve, switch on)
//	GET  /api/v1/retrievals/{id}/content     the file (file.retrieve, the evidence grant, switch on)
//
// Only from an open incident, only for a path one of its events recorded on
// that device, and only with a reason. The device uploads the file over its
// mutual-TLS channel; it is sealed under the deployment key at rest,
// refused above the tenant's size cap, and deleted when it expires. Reading
// it needs the same separate evidence grant as match evidence
// (users.may_view_evidence) on top of file.retrieve, and every request,
// upload, download and refusal is audited.

const (
	retrievalReasonMin = 10
	retrievalReasonMax = 500
)

type retrievalsView struct {
	CapabilityEnabled bool                       `json:"capability_enabled"`
	CanRetrieve       bool                       `json:"can_retrieve"`
	CanDownload       bool                       `json:"can_download"`
	NotifyEmployee    bool                       `json:"notify_employee"`
	MaxMB             int                        `json:"max_mb"`
	KeepDays          int                        `json:"keep_days"`
	Retrievals        []store.FileRetrieval      `json:"retrievals"`
	Candidates        []store.RetrievalCandidate `json:"candidates"`
}

func (s *Server) incidentIDOr400(w http.ResponseWriter, r *http.Request) (uuid.UUID, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed incident id")
		return uuid.Nil, false
	}
	return id, true
}

func (s *Server) handleListRetrievals(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	incidentID, ok := s.incidentIDOr400(w, r)
	if !ok {
		return
	}
	set, _, err := s.effectivePermissions(r.Context(), p)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !set.Has(rbac.FileRetrieve) && !set.Has(rbac.IncidentTriage) && p.Role != "auditor" {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}
	inc, err := s.db.GetIncident(r.Context(), p.TenantID, incidentID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	c, err := s.db.GetTenantCapability(r.Context(), p.TenantID, protocol.CapabilityFileRetrieval)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	opts := itops.RetrievalOptionsOf(c.Options)
	list, err := s.db.IncidentRetrievals(r.Context(), p.TenantID, incidentID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	view := retrievalsView{
		CapabilityEnabled: c.Enabled,
		CanRetrieve:       c.Enabled && set.Has(rbac.FileRetrieve) && store.IncidentOpen(inc.Status),
		CanDownload:       c.Enabled && set.Has(rbac.FileRetrieve) && p.MayViewEvidence,
		NotifyEmployee:    opts.NotifyEmployee, MaxMB: opts.MaxMB, KeepDays: opts.KeepDays,
		Retrievals: list, Candidates: []store.RetrievalCandidate{},
	}
	if view.CanRetrieve {
		if view.Candidates, err = s.db.IncidentFileCandidates(r.Context(), p.TenantID, incidentID, 50); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	writeJSON(w, r, http.StatusOK, view)
}

type requestRetrievalRequest struct {
	EventID string `json:"event_id"`
	Reason  string `json:"reason"`
}

func (s *Server) handleRequestRetrieval(w http.ResponseWriter, r *http.Request) {
	p, c, ok := s.requireCapability(w, r, rbac.FileRetrieve, protocol.CapabilityFileRetrieval)
	if !ok {
		return
	}
	incidentID, ok := s.incidentIDOr400(w, r)
	if !ok {
		return
	}
	var req requestRetrievalRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	eventID, err := uuid.Parse(req.EventID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "event_id is required")
		return
	}
	req.Reason = strings.TrimSpace(req.Reason)
	if n := utf8.RuneCountInString(req.Reason); n < retrievalReasonMin || n > retrievalReasonMax {
		writeError(w, r, http.StatusBadRequest,
			fmt.Sprintf("say why you need the file, in %d to %d characters", retrievalReasonMin, retrievalReasonMax))
		return
	}
	inc, err := s.db.GetIncident(r.Context(), p.TenantID, incidentID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "not found")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if !store.IncidentOpen(inc.Status) {
		writeErrorCode(w, r, http.StatusConflict, "incident_closed",
			"files can only be requested while the incident is open", nil)
		return
	}
	file, err := s.db.IncidentEventFile(r.Context(), p.TenantID, incidentID, eventID)
	if errors.Is(err, pgx.ErrNoRows) {
		writeError(w, r, http.StatusNotFound, "that event is not part of this incident, or names no file")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	dev, err := s.db.DeviceByID(r.Context(), p.TenantID, file.DeviceID)
	if err != nil {
		s.deviceLookupFailed(w, r, err)
		return
	}
	if dev.Retired() {
		writeError(w, r, http.StatusConflict, "the device has been retired")
		return
	}
	if s.commands == nil || !s.itops.Ready() {
		writeError(w, r, http.StatusServiceUnavailable, "file retrieval needs device commands and a key encryption key on this deployment")
		return
	}
	opts := itops.RetrievalOptionsOf(c.Options)
	ret, err := s.db.CreateRetrieval(r.Context(), p.TenantID, store.NewRetrieval{
		IncidentID: incidentID, EventID: eventID, DeviceID: file.DeviceID, Path: file.Path,
		Reason: req.Reason, RequestedBy: p.UserID,
		ExpiresAt: time.Now().UTC().Add(time.Duration(opts.KeepDays) * 24 * time.Hour),
		MaxBytes:  int64(opts.MaxMB) << 20, Notify: opts.NotifyEmployee,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tenant, err := s.db.GetTenant(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// The device refuses a retrieval whose command carries no sealed grant,
	// so the command must: the one path it may read, signed under the
	// tenant's active bundle signing key -- the key the device pinned at
	// enrolment and verifies every signed document with. The 503 gate above
	// already proved the itops service is Ready, so this fails only on a
	// store or key error, and the whole request answers 500 like the rest.
	grant, err := s.itops.RetrievalGrant(r.Context(), p.TenantID, file.DeviceID, ret.ID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	payload, err := json.Marshal(protocol.RetrieveFilePayload{
		RetrievalID: ret.ID.String(), Path: ret.Path, MaxBytes: ret.MaxBytes,
		NotifyUser: opts.NotifyEmployee, OrgName: tenant.Name,
		Grant: &grant,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	by := p.UserID
	cmd, err := s.db.CreateCommand(r.Context(), p.TenantID, file.DeviceID, protocol.CommandKindRetrieveFile, payload, &by)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.SetRetrievalCommand(r.Context(), p.TenantID, ret.ID, cmd.ID); err != nil {
		s.fail(w, r, err)
		return
	}
	s.commands.Pending().Notify(p.TenantID, file.DeviceID)
	s.auditOn(r, p, "file.retrieve.request", "incident", incidentID.String(), map[string]any{
		"retrieval": ret.ID.String(), "event": eventID.String(), "device": file.DeviceID.String(),
		"path": ret.Path, "reason": req.Reason, "max_bytes": ret.MaxBytes,
		"expires_at": ret.ExpiresAt, "employee_notified": opts.NotifyEmployee,
	})
	if err := s.db.AddSystemIncidentNote(r.Context(), p.TenantID, incidentID, p.Email,
		fmt.Sprintf("Requested the original file %s from %s: %s", ret.Path, dev.Hostname, req.Reason)); err != nil {
		s.log.Warn("incident note for a retrieval", "err", err)
	}
	writeJSON(w, r, http.StatusCreated, ret)
}

func (s *Server) handleRetrievalContent(w http.ResponseWriter, r *http.Request) {
	p, _, ok := s.requireCapability(w, r, rbac.FileRetrieve, protocol.CapabilityFileRetrieval)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed retrieval id")
		return
	}
	// The same grant beyond the role that match evidence needs: retrieving
	// a file and reading it are different things.
	if !p.MayViewEvidence {
		s.auditOn(r, p, "file.retrieve.download_denied", "retrieval", id.String(), nil)
		writeError(w, r, http.StatusForbidden, "reading a retrieved file requires the evidence grant")
		return
	}
	if !s.itops.Ready() {
		writeError(w, r, http.StatusServiceUnavailable, "file retrieval needs a key encryption key on this deployment")
		return
	}
	ret, sealed, err := s.db.RetrievalContent(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrRetrievalNotFound) {
		writeError(w, r, http.StatusNotFound, "no file is held for that retrieval; it may have expired")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	plain, err := s.itops.Open(r.Context(), sealed)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "file.retrieve.download", "retrieval", id.String(), map[string]any{
		"incident": ret.IncidentID.String(), "path": ret.Path, "sha256": ret.SHA256, "size": len(plain),
	})
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+downloadName(ret.Path)+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(plain)))
	w.Header().Set("X-Content-SHA256", ret.SHA256)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(plain)
}

// downloadName is the base name of a device path (either separator), reduced
// to characters that are safe inside a quoted header value.
func downloadName(p string) string {
	base := path.Base(strings.ReplaceAll(p, `\`, "/"))
	var b strings.Builder
	for _, c := range base {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', strings.ContainsRune("._- ()", c):
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	name := strings.TrimSpace(b.String())
	if name == "" || name == "." || name == ".." || name == "/" {
		return "retrieved-file"
	}
	if len(name) > 120 {
		name = name[:120]
	}
	return name
}
