package api

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/reportpack"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// gaps-p8, GC3: report-pack preview, links and file retention. The CSV/ZIP
// format and per-framework contents ride on the existing report-pack
// endpoints (reportpacks.go).

func (s *Server) p8ReportPackRoutes() {
	s.mux.Handle("GET /api/v1/report-packs/preview", s.authenticated(s.handleReportPackPreview))
	s.mux.Handle("GET /api/v1/report-packs/settings", s.authenticated(s.handleGetReportPackSettings))
	s.mux.Handle("PUT /api/v1/report-packs/settings", s.authenticated(s.handlePutReportPackSettings))
	s.mux.Handle("GET /api/v1/report-packs/links", s.authenticated(s.handleListReportPackLinks))
	s.mux.Handle("POST /api/v1/report-packs/links/{id}/revoke", s.authenticated(s.handleRevokeReportPackLink))
	s.mux.Handle("GET /api/v1/report-packs/{id}/file", s.authenticated(s.handleReportPackPDF))
	// Redeemed by an auditor outside the product: the token is the only
	// credential, and every use is audited in the sending workspace.
	s.mux.HandleFunc("GET "+reportpack.LinkPath+"{token}", s.handleRedeemReportPackLink)
}

func formatOrPDF(f string) string {
	if f == "" {
		return reportpack.FormatPDF
	}
	return f
}

// handleReportPackPreview shows what a pack would contain if generated now.
//
// GET /api/v1/report-packs/preview?framework=&from=&to=  (dates default to the last 30 days)
func (s *Server) handleReportPackPreview(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok || !s.reportPacksOr503(w, r) {
		return
	}
	q := r.URL.Query()
	to := time.Now().UTC().AddDate(0, 0, -1)
	from := to.AddDate(0, 0, -29)
	if raw := q.Get("from"); raw != "" {
		t, err := time.Parse(time.DateOnly, raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "from must be a date (YYYY-MM-DD)")
			return
		}
		from = t
	}
	if raw := q.Get("to"); raw != "" {
		t, err := time.Parse(time.DateOnly, raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "to must be a date (YYYY-MM-DD)")
			return
		}
		to = t
	}
	pv, err := s.reportPacks.PreviewPack(r.Context(), p.TenantID, q.Get("framework"), from, to)
	if errors.Is(err, reportpack.ErrInvalid) {
		writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), reportpack.ErrInvalid.Error()+": "))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, pv)
}

func (s *Server) handleGetReportPackSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	st, err := s.db.GetReportPackSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, st)
}

// Keep-for choices for generated files, in days.
var packKeepChoices = map[int]bool{90: true, 365: true, 1095: true, 2555: true}

func (s *Server) handlePutReportPackSettings(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	var req struct {
		KeepDays int `json:"keep_days"`
		LinkDays int `json:"link_days"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if !packKeepChoices[req.KeepDays] {
		writeError(w, r, http.StatusBadRequest, "keep_days must be 90, 365, 1095 or 2555")
		return
	}
	if req.LinkDays < 1 || req.LinkDays > 30 {
		writeError(w, r, http.StatusBadRequest, "link_days must be between 1 and 30")
		return
	}
	was, err := s.db.GetReportPackSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	st, err := s.db.SetReportPackSettings(r.Context(), p.TenantID, req.KeepDays, req.LinkDays, p.UserID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditChange(r, p, "report_pack.settings", "report_pack_settings", "", nil,
		map[string]any{"keep_days": was.KeepDays, "link_days": was.LinkDays},
		map[string]any{"keep_days": st.KeepDays, "link_days": st.LinkDays})
	writeJSON(w, r, http.StatusOK, st)
}

func (s *Server) handleListReportPackLinks(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	links, err := s.db.ListReportPackLinks(r.Context(), p.TenantID, 200)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"links": links})
}

// handleRevokeReportPackLink stops a link working at once: one sent to the
// wrong person need not stay live until it expires (gaps security L4).
// Owner or admin, the roles that schedule packs; audited in the same
// transaction as the revocation.
//
// POST /api/v1/report-packs/links/{id}/revoke
func (s *Server) handleRevokeReportPackLink(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "no such link")
		return
	}
	link, err := s.db.RevokeReportPackLink(r.Context(), p.TenantID, id, p.UserID, time.Now(),
		func(l store.ReportPackLink) store.AuditEntry {
			return s.p8AuditEntry(r, p, "report_pack.link_revoke", "report_pack", l.PackID.String(), map[string]any{
				"link": l.ID.String(), "recipient": l.Recipient, "downloads": l.Downloads,
			}, nil, nil)
		})
	switch {
	case errors.Is(err, store.ErrReportPackNotFound):
		writeError(w, r, http.StatusNotFound, "no such link")
		return
	case errors.Is(err, store.ErrReportPackLinkRevoked):
		writeError(w, r, http.StatusConflict, "this link is already revoked")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, link)
}

// handleRedeemReportPackLink serves the pack a link points at, while the
// link is unexpired, and records the download in the sending workspace's
// audit log.
func (s *Server) handleRedeemReportPackLink(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if len(token) < 20 || len(token) > 100 {
		http.Error(w, "This link is not valid.", http.StatusNotFound)
		return
	}
	tenantID, link, pack, err := s.db.RedeemReportPackLink(r.Context(), reportpack.LinkTokenHash(token), time.Now())
	switch {
	case errors.Is(err, store.ErrReportPackLinkExpired):
		http.Error(w, "This link has expired. Ask the sender for a new one.", http.StatusGone)
		return
	case errors.Is(err, store.ErrReportPackLinkRevoked):
		http.Error(w, "The sender has withdrawn this link. Ask them for a new one.", http.StatusGone)
		return
	case errors.Is(err, store.ErrReportPackNotFound):
		http.Error(w, "This link is not valid, or the file is no longer kept.", http.StatusNotFound)
		return
	case err != nil:
		s.log.Error("report pack link redeem failed", "err", err)
		http.Error(w, "Something went wrong. Try again later.", http.StatusInternalServerError)
		return
	}
	detail, _ := json.Marshal(map[string]any{
		"link": link.ID.String(), "recipient": link.Recipient, "framework": pack.FrameworkID,
		"downloads": link.Downloads,
	})
	if _, err := s.db.AppendAudit(r.Context(), store.AuditEntry{
		TenantID: tenantID, Action: "report_pack.link_download", TargetType: "report_pack",
		TargetID: pack.ID.String(), Detail: detail, IP: clientIP(r), UserAgent: r.UserAgent(),
	}); err != nil {
		// The download is the audited act: with no record of it, the file
		// is not served.
		s.log.Error("report pack link audit failed; not serving the file", "err", err)
		http.Error(w, "Something went wrong. Try again later.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", reportpack.PackContentType(pack.Format))
	w.Header().Set("Content-Disposition", `attachment; filename="`+reportpack.PackFilename(pack)+`"`)
	w.Header().Set("X-Content-SHA256", hex.EncodeToString(pack.SHA256))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(pack.PDF)
}
