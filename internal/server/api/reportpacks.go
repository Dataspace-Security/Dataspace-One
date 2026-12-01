package api

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/compliance"
	"github.com/dataspace-security/dssone/internal/server/reportpack"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Compliance report packs: one PDF per framework, for a period, that a
// compliance officer hands a regulator. See internal/server/reportpack.
//
// Who may do what:
//   - reading the history, downloading a pack, generating one on demand:
//     owner, admin, auditor -- the same readers as the audit log and the
//     Compliance Center, because a pack is that page, printed;
//   - creating, changing and deleting schedules: owner and admin, because a
//     schedule emails a document out of the product to addresses it names.
//
// Every generation, download and schedule change is audited.

// reportPackRow is a pack as the console lists it.
type reportPackRow struct {
	store.ReportPack
	PeriodFrom string          `json:"period_from"`
	PeriodTo   string          `json:"period_to"`
	Summary    reportPackCount `json:"summary"`
	SHA256Hex  string          `json:"sha256"`
}

type reportPackCount struct {
	Total     int `json:"total"`
	Satisfied int `json:"satisfied"`
	Gaps      int `json:"gaps"`
	Manual    int `json:"manual"`
	Unknown   int `json:"unknown"`
}

func reportPackRowOf(p store.ReportPack) reportPackRow {
	return reportPackRow{
		ReportPack: p,
		PeriodFrom: p.PeriodFrom.Format(time.DateOnly),
		PeriodTo:   p.PeriodTo.Format(time.DateOnly),
		Summary: reportPackCount{Total: p.Total, Satisfied: p.Satisfied, Gaps: p.Gaps,
			Manual: p.Manual, Unknown: p.Unknown},
		SHA256Hex: hex.EncodeToString(p.SHA256),
	}
}

func (s *Server) reportPacksOr503(w http.ResponseWriter, r *http.Request) bool {
	if s.reportPacks == nil {
		writeError(w, r, http.StatusServiceUnavailable, "report packs are not configured")
		return false
	}
	return true
}

// handleReportPackFrameworks lists what a pack can be produced for.
func (s *Server) handleReportPackFrameworks(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	type fw struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		Authority string `json:"authority"`
		// Contents is what a pack generated now lists, control by control
		// (gaps-p8, GC3). Absent when the evaluation could not run.
		Contents []compliance.PackContentItem `json:"contents,omitempty"`
	}
	// gaps-p8 (GC3): the live evaluation behind each framework's "What's
	// included", the same one Compliance shows.
	contents := map[string][]compliance.PackContentItem{}
	if s.compliance != nil && s.reportPacks != nil {
		if frameworks, err := s.compliance.Evaluate(r.Context(), p.TenantID); err == nil {
			_, outside, err := s.reportPacks.ControlExtras(r.Context(), p.TenantID)
			if err == nil {
				for _, f := range frameworks {
					contents[f.ID] = compliance.PackContents(f, outside[f.ID])
				}
			}
		} else {
			s.log.Warn("report pack contents: evaluate failed", "err", err)
		}
	}
	out := []fw{}
	for _, f := range reportpack.Frameworks() {
		out = append(out, fw{ID: f.ID, Name: f.Name, Authority: f.Authority, Contents: contents[f.ID]})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"frameworks":      out,
		"cadences":        []string{reportpack.Weekly, reportpack.Monthly, reportpack.Quarterly},
		"mail_configured": s.reportPacks != nil && s.reportPacks.MailConfigured(),
		// gaps-p8 (GC3).
		"formats":    []string{reportpack.FormatPDF, reportpack.FormatCSVZip},
		"deliveries": []string{reportpack.DeliverEmail, reportpack.DeliverLink, reportpack.DeliverDownload},
		"link_ready": s.reportPacks != nil && s.reportPacks.LinkReady(),
	})
}

// handleListReportPacks is the pack history: who, when, which.
func (s *Server) handleListReportPacks(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	packs, err := s.db.ListReportPacks(r.Context(), p.TenantID, limit)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows := make([]reportPackRow, 0, len(packs))
	for _, pk := range packs {
		rows = append(rows, reportPackRowOf(pk))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"packs": rows})
}

type generateReportPacksRequest struct {
	FrameworkIDs []string `json:"framework_ids"`
	From         string   `json:"from"`
	To           string   `json:"to"`
	// Format is "pdf" (the default) or "csv_zip" (gaps-p8, GC3).
	Format string `json:"format"`
	// Redacted produces the G-86 redacted copy: owners and user ids are
	// stable HMAC pseudonyms and IP addresses in evidence text are
	// masked. Without a key manager on the deployment the pack comes
	// back unredacted and says so on its cover page.
	Redacted bool `json:"redacted"`
}

// handleGenerateReportPacks produces one pack per framework now.
func (s *Server) handleGenerateReportPacks(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok || !s.reportPacksOr503(w, r) {
		return
	}
	var req generateReportPacksRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	from, errFrom := time.Parse(time.DateOnly, req.From)
	to, errTo := time.Parse(time.DateOnly, req.To)
	if errFrom != nil || errTo != nil {
		writeError(w, r, http.StatusBadRequest, "from and to must be dates (YYYY-MM-DD)")
		return
	}
	by := p.UserID
	packs, err := s.reportPacks.Generate(r.Context(), reportpack.Request{
		TenantID: p.TenantID, FrameworkIDs: req.FrameworkIDs, From: from, To: to,
		By: &by, ByLabel: p.Email, Format: req.Format, Redacted: req.Redacted,
	})
	if errors.Is(err, reportpack.ErrInvalid) {
		writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), reportpack.ErrInvalid.Error()+": "))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows := make([]reportPackRow, 0, len(packs))
	ids := make([]string, 0, len(packs))
	for _, pk := range packs {
		rows = append(rows, reportPackRowOf(pk))
		ids = append(ids, pk.ID.String())
	}
	s.auditOn(r, p, "report_pack.generate", "report_pack", strings.Join(ids, ","), map[string]any{
		"frameworks": req.FrameworkIDs, "from": req.From, "to": req.To,
		"format": formatOrPDF(req.Format), "redacted": req.Redacted,
	})
	writeJSON(w, r, http.StatusCreated, map[string]any{"packs": rows})
}

// handleReportPackPDF hands back exactly the document that was produced
// (and, for a scheduled pack, emailed), never a regenerated one.
func (s *Server) handleReportPackPDF(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	pack, err := s.db.ReportPackPDF(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrReportPackNotFound) {
		writeError(w, r, http.StatusNotFound, "no such report pack")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "report_pack.download", "report_pack", pack.ID.String(), map[string]any{
		"framework": pack.FrameworkID, "format": pack.Format,
	})
	w.Header().Set("Content-Type", reportpack.PackContentType(pack.Format))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, reportpack.PackFilename(pack)))
	w.Header().Set("X-Content-SHA256", hex.EncodeToString(pack.SHA256))
	// G-83: the deployment signature, served with the file it signs so a
	// download can be checked against the public key from /signing-key.
	// Empty signature (a pack from before signing, or a deployment without
	// a key) omits the header: its absence means "not signed", not "bad".
	if len(pack.Signature) > 0 {
		w.Header().Set("X-Report-Pack-Signature", base64.StdEncoding.EncodeToString(pack.Signature))
		w.Header().Set("X-Report-Pack-Signer-Key", pack.SignerKeyID)
	}
	w.Header().Set("Cache-Control", "private, no-store")
	_, _ = w.Write(pack.PDF)
}

// --- Schedules ----------------------------------------------------------------

type reportScheduleRequest struct {
	Name         string   `json:"name"`
	FrameworkIDs []string `json:"framework_ids"`
	Cadence      string   `json:"cadence"`
	Delivery     string   `json:"delivery"`
	// Format is "pdf" (the default) or "csv_zip" (gaps-p8, GC3).
	Format     string   `json:"format"`
	Recipients []string `json:"recipients"`
	// Enabled is read on update only; a new schedule is enabled.
	Enabled *bool `json:"enabled"`
}

// validate normalises the request and returns the message for a 400.
func (req *reportScheduleRequest) validate() string {
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || len([]rune(req.Name)) > 120 {
		return "name is required (at most 120 characters)"
	}
	if err := reportpack.ValidateFrameworks(req.FrameworkIDs); err != nil {
		return strings.TrimPrefix(err.Error(), reportpack.ErrInvalid.Error()+": ")
	}
	if !reportpack.ValidCadence(req.Cadence) {
		return "cadence must be weekly, monthly or quarterly"
	}
	if req.Delivery != reportpack.DeliverEmail && req.Delivery != reportpack.DeliverDownload &&
		req.Delivery != reportpack.DeliverLink {
		return "delivery must be email, link or download"
	}
	if !reportpack.ValidFormat(req.Format) {
		return "format must be pdf or csv_zip"
	}
	req.Format = formatOrPDF(req.Format)
	seen := map[string]bool{}
	var clean []string
	for _, raw := range req.Recipients {
		addr := strings.ToLower(strings.TrimSpace(raw))
		if addr == "" {
			continue
		}
		parsed, err := mail.ParseAddress(addr)
		if err != nil || parsed.Address != addr || len(addr) > 320 {
			return fmt.Sprintf("%q is not an email address", raw)
		}
		if !seen[addr] {
			seen[addr] = true
			clean = append(clean, addr)
		}
	}
	if len(clean) > reportpack.MaxRecipients {
		return fmt.Sprintf("at most %d recipients", reportpack.MaxRecipients)
	}
	if (req.Delivery == reportpack.DeliverEmail || req.Delivery == reportpack.DeliverLink) && len(clean) == 0 {
		return "email delivery needs at least one recipient"
	}
	if clean == nil {
		clean = []string{}
	}
	req.Recipients = clean
	return ""
}

func (s *Server) handleListReportSchedules(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	schedules, err := s.db.ListReportSchedules(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"schedules": schedules})
}

func (s *Server) handleCreateReportSchedule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok || !s.reportPacksOr503(w, r) {
		return
	}
	var req reportScheduleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if msg := req.validate(); msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	by := p.UserID
	sc, err := s.db.CreateReportSchedule(r.Context(), store.ReportSchedule{
		TenantID: p.TenantID, Name: req.Name, FrameworkIDs: req.FrameworkIDs,
		Cadence: req.Cadence, Delivery: req.Delivery, Format: req.Format, Recipients: req.Recipients,
		Enabled: true, NextRunAt: reportpack.NextRun(req.Cadence, time.Now()), CreatedBy: &by,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "report_schedule.create", "report_schedule", sc.ID.String(), scheduleAuditDetail(sc))
	writeJSON(w, r, http.StatusCreated, sc)
}

func (s *Server) handleUpdateReportSchedule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok || !s.reportPacksOr503(w, r) {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	var req reportScheduleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if msg := req.validate(); msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	current, err := s.db.GetReportSchedule(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrReportScheduleNotFound) {
		writeError(w, r, http.StatusNotFound, "no such schedule")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	next := current.NextRunAt
	enabled := current.Enabled
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	// A new cadence, or a schedule switched back on after a pause, runs at
	// the next boundary from now -- not at a stale one that would fire at
	// once and report on a period nobody asked for.
	if req.Cadence != current.Cadence || (enabled && !current.Enabled) {
		next = reportpack.NextRun(req.Cadence, time.Now())
	}
	sc, err := s.db.UpdateReportSchedule(r.Context(), store.ReportSchedule{
		ID: id, TenantID: p.TenantID, Name: req.Name, FrameworkIDs: req.FrameworkIDs,
		Cadence: req.Cadence, Delivery: req.Delivery, Format: req.Format, Recipients: req.Recipients,
		Enabled: enabled, NextRunAt: next,
	})
	if errors.Is(err, store.ErrReportScheduleNotFound) {
		writeError(w, r, http.StatusNotFound, "no such schedule")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	detail := scheduleAuditDetail(sc)
	detail["was"] = scheduleAuditDetail(current)
	s.auditOn(r, p, "report_schedule.update", "report_schedule", sc.ID.String(), detail)
	writeJSON(w, r, http.StatusOK, sc)
}

func (s *Server) handleDeleteReportSchedule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	current, err := s.db.GetReportSchedule(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrReportScheduleNotFound) {
		writeError(w, r, http.StatusNotFound, "no such schedule")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if err := s.db.DeleteReportSchedule(r.Context(), p.TenantID, id); err != nil {
		if errors.Is(err, store.ErrReportScheduleNotFound) {
			writeError(w, r, http.StatusNotFound, "no such schedule")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "report_schedule.delete", "report_schedule", id.String(), scheduleAuditDetail(current))
	w.WriteHeader(http.StatusNoContent)
}

// handleRunReportSchedule runs a schedule now, outside its cadence (RP-3):
// the packs for the period that ended yesterday, delivered as the schedule
// delivers them. The schedule's next run does not move. Admin-only, like
// the rest of schedules, and audited with the packs it produced.
//
// POST /api/v1/report-schedules/{id}/run → 201 {packs, delivery_error?}
func (s *Server) handleRunReportSchedule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok || !s.reportPacksOr503(w, r) {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "invalid id")
		return
	}
	sc, err := s.db.GetReportSchedule(r.Context(), p.TenantID, id)
	if errors.Is(err, store.ErrReportScheduleNotFound) {
		writeError(w, r, http.StatusNotFound, "no such schedule")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	packs, delivery, err := s.reportPacks.RunNow(r.Context(), sc, p.UserID, p.Email)
	if errors.Is(err, reportpack.ErrInvalid) {
		writeError(w, r, http.StatusBadRequest, strings.TrimPrefix(err.Error(), reportpack.ErrInvalid.Error()+": "))
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows := make([]reportPackRow, 0, len(packs))
	ids := make([]string, 0, len(packs))
	for _, pk := range packs {
		rows = append(rows, reportPackRowOf(pk))
		ids = append(ids, pk.ID.String())
	}
	detail := scheduleAuditDetail(sc)
	detail["packs"] = ids
	body := map[string]any{"packs": rows}
	if delivery != nil {
		detail["delivery_error"] = delivery.Error()
		body["delivery_error"] = delivery.Error()
	}
	s.auditOn(r, p, "report_schedule.run", "report_schedule", sc.ID.String(), detail)
	writeJSON(w, r, http.StatusCreated, body)
}

func scheduleAuditDetail(sc store.ReportSchedule) map[string]any {
	return map[string]any{
		"name": sc.Name, "frameworks": sc.FrameworkIDs, "cadence": sc.Cadence,
		"delivery": sc.Delivery, "recipients": sc.Recipients, "enabled": sc.Enabled,
		"format": sc.Format,
	}
}
