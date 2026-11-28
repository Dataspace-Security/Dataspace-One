package api

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/retention"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// gaps-p8, GC10: retention and privacy extras -- the deletion log, when the
// sweep runs next, recording retention, the data-request log and ZIP export,
// and employee notice versions. The scoped legal hold extends the existing
// PUT /api/v1/retention/legal-hold (retention.go).

func (s *Server) p8RetentionRoutes() {
	s.mux.Handle("GET /api/v1/retention/extras", s.authenticated(s.handleRetentionExtras))
	s.mux.Handle("GET /api/v1/retention/deletion-log", s.authenticated(s.handleDeletionLog))
	s.mux.Handle("GET /api/v1/dsar/requests", s.authenticated(s.handleListDSARRequests))
	s.mux.Handle("POST /api/v1/dsar/export.zip", s.authenticated(s.handleDSARExportZip))
	s.mux.Handle("GET /api/v1/notice/versions", s.authenticated(s.handleNoticeVersions))
}

// handleRetentionExtras is the Data retention page's band and the rows that
// are not windows: when the sweep last ran and runs next, what happens to
// remote session recordings, how many data requests were run in 90 days and
// the employee notice's current version.
//
// Open to every console role, like GET /api/v1/retention: what is kept and
// when it is deleted is exactly what an auditor reads.
func (s *Server) handleRetentionExtras(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	ctx := r.Context()

	last, err := s.db.LastRetentionRun(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	sweep := map[string]any{
		"interval_hours": int(retention.SweepInterval / time.Hour),
		// The sweep also runs once each time the server starts.
		"runs_at_start": true,
	}
	if last != nil {
		sweep["last_run_at"] = last.UTC().Format(time.RFC3339)
		next := last.Add(retention.SweepInterval)
		if next.Before(time.Now()) {
			// Overdue: the server restarted or the pass is running now.
			next = time.Now()
		}
		sweep["next_run_at"] = next.UTC().Format(time.RFC3339)
	}

	remote, err := s.db.RemoteSettingsFor(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	_, requests, err := s.db.ListDSARRequests(ctx, tenantID, time.Now().Add(-90*24*time.Hour), 1)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	versions, err := s.db.ListNoticeVersions(ctx, tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	var notice any
	if len(versions) > 0 {
		v := versions[0]
		notice = map[string]any{"version": v.Version, "published_at": v.PublishedAt.UTC().Format(time.RFC3339),
			"published_by_email": v.PublishedByEmail}
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"sweep": sweep,
		"recordings": map[string]any{
			// Nothing captures a remote session recording yet: the switch
			// cannot be turned on (remote.SetSettings), so no recording is
			// ever stored and none is deleted. The retention the setting
			// would apply is reported so the page can say so truthfully.
			"available":      false,
			"enabled":        remote.RecordingEnabled,
			"retention_days": remote.RecordingRetentionDays,
		},
		"data_requests_90d": requests,
		"notice":            notice,
	})
}

// handleDeletionLog lists what the retention sweep deleted, per pass, by
// kind and count. Owner, admin or auditor; it holds no deleted content.
//
// GET /api/v1/retention/deletion-log?all=1&limit=
func (s *Server) handleDeletionLog(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := s.db.ListRetentionRuns(r.Context(), p.TenantID, store.RetentionRunFilter{
		DeletedOnly: r.URL.Query().Get("all") != "1", Limit: limit,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	last, err := s.db.LastRetentionRun(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body := map[string]any{"runs": runs}
	if last != nil {
		body["last_run_at"] = last.UTC().Format(time.RFC3339)
	}
	writeJSON(w, r, http.StatusOK, body)
}

// handleListDSARRequests lists the data-subject requests run in a window
// (default 90 days). Admin only, like the requests themselves: it names the
// people whose data was asked for.
//
// GET /api/v1/dsar/requests?days=90
func (s *Server) handleListDSARRequests(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	days := 90
	if raw := r.URL.Query().Get("days"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 3650 {
			writeError(w, r, http.StatusBadRequest, "days must be between 1 and 3650")
			return
		}
		days = n
	}
	list, total, err := s.db.ListDSARRequests(r.Context(), p.TenantID,
		time.Now().Add(-time.Duration(days)*24*time.Hour), 100)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"requests": list, "total": total, "days": days})
}

// recordDSARRequest appends to the request log. Best effort: the request
// already ran and is on the audit chain.
func (s *Server) recordDSARRequest(r *http.Request, p tenancy.Principal, identifier, kind, outcome string, rows int64) {
	by := p.UserID
	var byPtr *uuid.UUID
	if by != uuid.Nil {
		byPtr = &by
	}
	if err := s.db.RecordDSARRequest(r.Context(), p.TenantID, identifier, kind, outcome, rows, byPtr, p.Email); err != nil {
		s.log.Warn("could not record dsar request", "kind", kind, "err", err)
	}
}

// dsarRowCount totals the export's categories, leaving out the "of which"
// sub-lines that are already counted in their parent.
func dsarRowCount(sum dsarSummary) int64 {
	var n int64
	for _, c := range sum.Categories {
		if strings.HasPrefix(c.Label, " ") {
			continue
		}
		n += int64(c.Count)
	}
	return n
}

// handleDSARExportZip is the export as a ZIP: the same JSON the console
// shows, the readable summary, and a manifest with each file's SHA-256. No
// evidence files: the export never includes matched content (see
// FindSubjectData). Admin only and audited, like the JSON export.
//
// POST /api/v1/dsar/export.zip  {"identifier": "…"}
func (s *Server) handleDSARExportZip(w http.ResponseWriter, r *http.Request) {
	p, rec, ok := s.readSubject(w, r)
	if !ok {
		return
	}
	body, summary := dsarExportBody(rec)
	exportJSON, err := json.MarshalIndent(body, "", "  ")
	if err != nil {
		s.fail(w, r, err)
		return
	}
	files := []struct {
		name string
		data []byte
	}{
		{"subject-export.json", exportJSON},
		{"summary.txt", []byte(summary.Text)},
	}
	type manifestFile struct {
		Name   string `json:"name"`
		Size   int    `json:"size_bytes"`
		SHA256 string `json:"sha256"`
	}
	manifest := struct {
		GeneratedAt  string         `json:"generated_at"`
		GeneratedBy  string         `json:"generated_by"`
		SubjectHash  string         `json:"subject_hash"`
		CoverageNote string         `json:"coverage_note"`
		Evidence     string         `json:"evidence"`
		Files        []manifestFile `json:"files"`
	}{
		GeneratedAt:  rec.GeneratedAt.Format(time.RFC3339),
		GeneratedBy:  p.Email,
		SubjectHash:  hex.EncodeToString(store.SubjectHash(p.TenantID, rec.Identifier)),
		CoverageNote: rec.CoverageNote,
		Evidence:     "not included: matched content is personal data about the customer, not the employee",
	}
	for _, f := range files {
		sum := sha256.Sum256(f.data)
		manifest.Files = append(manifest.Files, manifestFile{Name: f.name, Size: len(f.data), SHA256: hex.EncodeToString(sum[:])})
	}
	manifestJSON, _ := json.MarshalIndent(manifest, "", "  ")

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range append(files, struct {
		name string
		data []byte
	}{"manifest.json", manifestJSON}) {
		fw, err := zw.CreateHeader(&zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: rec.GeneratedAt})
		if err != nil {
			s.fail(w, r, err)
			return
		}
		if _, err := fw.Write(f.data); err != nil {
			s.fail(w, r, err)
			return
		}
	}
	if err := zw.Close(); err != nil {
		s.fail(w, r, err)
		return
	}
	zipSum := sha256.Sum256(buf.Bytes())

	detail := map[string]any{"account_found": rec.Account != nil, "truncated": rec.Truncated,
		"zip_sha256": hex.EncodeToString(zipSum[:]), "size_bytes": buf.Len()}
	for _, c := range summary.Categories {
		detail[c.Key] = c.Count
	}
	s.auditOn(r, p, "dsar.export_zip", "subject", rec.Identifier, detail)
	s.recordDSARRequest(r, p, rec.Identifier, store.DSARKindExportZip, store.DSAROutcomeExported, dsarRowCount(summary))

	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="dsar-%s.zip"`,
		rec.GeneratedAt.Format(time.DateOnly)))
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-SHA256", hex.EncodeToString(zipSum[:]))
	_, _ = w.Write(buf.Bytes())
}

// handleNoticeVersions lists every published version of the employee notice,
// newest first. Readable by the roles that read the notice.
func (s *Server) handleNoticeVersions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, "owner", "admin", "analyst", "auditor")
	if !ok {
		return
	}
	versions, err := s.db.ListNoticeVersions(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"versions": versions})
}

// legalHoldScopeRequest is the scope part of PUT /api/v1/retention/legal-hold.
// Omitted scope is the whole workspace, as before 0214.
type legalHoldScopeRequest struct {
	Scope     string   `json:"scope"`
	People    []string `json:"people"`
	DeviceIDs []string `json:"device_ids"`
}

// parseLegalHoldScope validates a requested scope: people must be email
// addresses, devices must be this workspace's, and a scoped hold must name
// at least one (at most 500 together).
func (s *Server) parseLegalHoldScope(r *http.Request, tenantID uuid.UUID, req legalHoldScopeRequest) (store.LegalHoldScope, string) {
	switch req.Scope {
	case "", store.LegalHoldWorkspace:
		if len(req.People) > 0 || len(req.DeviceIDs) > 0 {
			return store.LegalHoldScope{}, "a workspace hold covers everyone; name people or devices only with scope \"scoped\""
		}
		return store.LegalHoldScope{Scope: store.LegalHoldWorkspace}, ""
	case store.LegalHoldScoped:
	default:
		return store.LegalHoldScope{}, "scope must be workspace or scoped"
	}
	out := store.LegalHoldScope{Scope: store.LegalHoldScoped}
	for _, raw := range req.People {
		p := strings.ToLower(strings.TrimSpace(raw))
		if p == "" {
			continue
		}
		if a, err := mail.ParseAddress(p); err != nil || a.Address != p || len(p) > 320 {
			return store.LegalHoldScope{}, fmt.Sprintf("%q is not an email address", raw)
		}
		out.People = append(out.People, p)
	}
	for _, raw := range req.DeviceIDs {
		id, err := uuid.Parse(strings.TrimSpace(raw))
		if err != nil {
			return store.LegalHoldScope{}, fmt.Sprintf("%q is not a device id", raw)
		}
		out.DeviceIDs = append(out.DeviceIDs, id)
	}
	if len(out.People)+len(out.DeviceIDs) == 0 {
		return store.LegalHoldScope{}, "a scoped hold names at least one person or device"
	}
	if len(out.People)+len(out.DeviceIDs) > 500 {
		return store.LegalHoldScope{}, "a scoped hold names at most 500 people and devices"
	}
	if len(out.DeviceIDs) > 0 {
		n, err := s.db.CountTenantDevices(r.Context(), tenantID, out.DeviceIDs)
		if err != nil {
			return store.LegalHoldScope{}, "could not check the devices"
		}
		if n != len(uniqueUUIDs(out.DeviceIDs)) {
			return store.LegalHoldScope{}, "a named device is not in this workspace"
		}
	}
	return out, ""
}

func uniqueUUIDs(ids []uuid.UUID) map[uuid.UUID]bool {
	m := make(map[uuid.UUID]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// holdState is a hold as the Audit log's before → after panel shows it.
func holdState(h *store.LegalHold) any {
	if h == nil {
		return map[string]any{"legal_hold": "off"}
	}
	return map[string]any{
		"legal_hold": "on", "scope": h.Scope, "people": h.People,
		"device_ids": h.DeviceIDs, "reason": h.Reason,
	}
}
