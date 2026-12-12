package api

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/reportpack"
	"github.com/dataspace-security/dssone/internal/server/reports"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Reports (PRD 19): executive and operational reports, the custom report
// builder, exports, saved reports and their schedules and share links. The
// engine is internal/server/reports; this file is its HTTP face.
//
// Who may do what:
//   - reading the catalogue, running any report, exporting it and saving
//     reports of one's own: export.read -- owner, admin and auditor by
//     default, the readers of report packs and the audit log, or anyone a
//     custom role gives it to;
//   - schedules and share links, which send a report out of the product,
//     and revoking a link: export.read and an owner or admin, the roles that
//     schedule and share report packs;
//   - changing or deleting a saved report: its owner, or an owner or admin
//     for a report shared beyond its owner. A private report is invisible to
//     everyone else, admins included: it is not found, rather than refused.
//
// Every save, change, delete, export, file download, share, schedule change
// and run-now is audited. Running a report on screen is a read, like any
// other list in the console, and is not.

func (s *Server) requireReports(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	return s.require(w, r, rbac.ExportRead)
}

// requireReportsAdmin is export.read held by an owner or admin.
func (s *Server) requireReportsAdmin(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, ok := s.require(w, r, rbac.ExportRead)
	if !ok {
		return p, false
	}
	if !p.IsAdmin() {
		writeError(w, r, http.StatusForbidden, "only an owner or admin can schedule or share reports")
		return tenancy.Principal{}, false
	}
	return p, true
}

func viewerOf(p tenancy.Principal) store.ReportViewer {
	return store.ReportViewer{UserID: p.UserID, Role: p.Role}
}

// reportError answers a reports error: a 400 for a request the engine
// refused, otherwise the usual 500.
func (s *Server) reportError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, reports.ErrInvalid) {
		writeError(w, r, http.StatusBadRequest, reports.Message(err))
		return
	}
	s.fail(w, r, err)
}

// --- Catalogue and runs ---------------------------------------------------------

// builtinRoleNames are the roles a report may be shared with besides the
// workspace's custom roles.
var builtinRoleNames = []string{"owner", "admin", "analyst", "auditor"}

// handleReportsCatalog is everything the Reports page and the builder
// choose from: the built-in reports, the datasets and their columns, the
// operators and summaries by type, formats, cadences and roles.
func (s *Server) handleReportsCatalog(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	custom, err := s.db.ReportRoleNames(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"builtins":        reports.Builtins(),
		"datasets":        reports.Datasets(),
		"operators":       reports.Operators(),
		"aggregates":      reports.AggregateFns(),
		"charts":          []string{"table", "bar", "line", "pie"},
		"formats":         []string{reports.FormatCSV, reports.FormatXLSX, reports.FormatPDF},
		"cadences":        []string{reportpack.Weekly, reportpack.Monthly, reportpack.Quarterly},
		"deliveries":      []string{reportpack.DeliverEmail, reportpack.DeliverLink, reportpack.DeliverDownload},
		"roles":           append(slices.Clone(builtinRoleNames), custom...),
		"max_rows":        reports.MaxRows,
		"max_period_days": reports.MaxPeriodDays,
		"mail_configured": s.reports.MailConfigured(),
		"link_ready":      s.reports.LinkReady(),
		"can_manage":      p.IsAdmin(),
	})
}

// runRequest names a report (a built-in id, or a custom spec) and a period.
type runRequest struct {
	BuiltinID string        `json:"builtin_id"`
	Spec      *reports.Spec `json:"spec"`
	From      string        `json:"from"`
	To        string        `json:"to"`
	Compare   bool          `json:"compare"`
	Format    string        `json:"format"`
}

func (req runRequest) definition() (reports.Definition, error) {
	switch {
	case req.BuiltinID != "" && req.Spec != nil:
		return reports.Definition{}, fmt.Errorf("%w: name a built-in report or a custom spec, not both", reports.ErrInvalid)
	case req.BuiltinID != "":
		return reports.Definition{BuiltinID: req.BuiltinID}, nil
	case req.Spec != nil:
		return reports.Definition{Custom: *req.Spec}, nil
	}
	return reports.Definition{}, fmt.Errorf("%w: name a built-in report or give a custom spec", reports.ErrInvalid)
}

// handleRunReport runs a built-in report or an unsaved custom spec for a
// period, optionally against the previous period of equal length.
//
// POST /api/v1/reports/run {builtin_id | spec, from, to, compare}
func (s *Server) handleRunReport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	var req runRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	def, err := req.definition()
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	period, err := reports.ParsePeriod(req.From, req.To, s.reports.Now())
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	out, err := s.reports.Run(r.Context(), p.TenantID, def, period, req.Compare)
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

// exportOut renders a run and serves it, audited as an export.
func (s *Server) exportOut(w http.ResponseWriter, r *http.Request, p tenancy.Principal, out reports.Output,
	format, targetType, target string) {
	if !reports.ValidFormat(format) {
		writeError(w, r, http.StatusBadRequest, "format must be csv, xlsx or pdf")
		return
	}
	file, err := s.reports.RenderFile(r.Context(), p.TenantID, out, format, p.Email)
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	s.auditOn(r, p, "report.export", targetType, target, map[string]any{
		"report": out.ReportID, "title": out.Title, "format": format,
		"from": out.Period.From, "to": out.Period.To, "compared": out.Previous != nil, "rows": out.Rows(),
	})
	w.Header().Set("Content-Type", reports.ContentType(format))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, reports.Filename(out.Title, out.Period, format)))
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(file) // #nosec G705 -- a generated report file served as a download with its own content type and nosniff
}

// handleExportReport exports a built-in report or an unsaved custom spec.
//
// POST /api/v1/reports/export {builtin_id | spec, from, to, compare, format}
func (s *Server) handleExportReport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	var req runRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if !reports.ValidFormat(req.Format) {
		writeError(w, r, http.StatusBadRequest, "format must be csv, xlsx or pdf")
		return
	}
	def, err := req.definition()
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	period, err := reports.ParsePeriod(req.From, req.To, s.reports.Now())
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	out, err := s.reports.Run(r.Context(), p.TenantID, def, period, req.Compare)
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	target := req.BuiltinID
	if target == "" {
		target = "custom:" + req.Spec.Dataset
	}
	s.exportOut(w, r, p, out, req.Format, "report", target)
}

// periodQuery reads from, to and compare from the query string.
func (s *Server) periodQuery(r *http.Request) (reports.Period, bool, error) {
	q := r.URL.Query()
	period, err := reports.ParsePeriod(q.Get("from"), q.Get("to"), s.reports.Now())
	compare, _ := strconv.ParseBool(q.Get("compare"))
	return period, compare, err
}

// handleExportBuiltinReport is the download link for a built-in report.
//
// GET /api/v1/reports/builtin/{id}/export?format=&from=&to=&compare=
func (s *Server) handleExportBuiltinReport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	format := r.URL.Query().Get("format")
	if !reports.ValidFormat(format) {
		writeError(w, r, http.StatusBadRequest, "format must be csv, xlsx or pdf")
		return
	}
	period, compare, err := s.periodQuery(r)
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	id := r.PathValue("id")
	out, err := s.reports.Run(r.Context(), p.TenantID, reports.Definition{BuiltinID: id}, period, compare)
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	s.exportOut(w, r, p, out, format, "report", id)
}

// --- Saved reports --------------------------------------------------------------

type savedReportRequest struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	BuiltinID   string        `json:"builtin_id"`
	Spec        *reports.Spec `json:"spec"`
	Visibility  string        `json:"visibility"`
	Roles       []string      `json:"roles"`
}

// validate normalises the request into a store row (without ids) and
// returns the message for a 400.
func (s *Server) validateSavedReport(r *http.Request, p tenancy.Principal, req savedReportRequest) (store.SavedReport, string) {
	out := store.SavedReport{
		Name:        strings.Join(strings.Fields(req.Name), " "),
		Description: strings.TrimSpace(req.Description),
		Visibility:  req.Visibility,
	}
	if n := len([]rune(out.Name)); n < 1 || n > 120 {
		return out, "name is required (at most 120 characters)"
	}
	if len([]rune(out.Description)) > 500 {
		return out, "the description is at most 500 characters"
	}
	switch {
	case req.BuiltinID != "" && req.Spec != nil:
		return out, "save a built-in report or a custom spec, not both"
	case req.BuiltinID != "":
		if _, ok := reports.LookupBuiltin(req.BuiltinID); !ok {
			return out, fmt.Sprintf("unknown report %q", req.BuiltinID)
		}
		out.Kind, out.BuiltinID, out.Spec = "builtin", req.BuiltinID, json.RawMessage(`{}`)
	case req.Spec != nil:
		if err := reports.Validate(*req.Spec); err != nil {
			return out, reports.Message(err)
		}
		raw, err := json.Marshal(req.Spec)
		if err != nil {
			return out, "the spec cannot be saved"
		}
		out.Kind, out.Spec = "custom", raw
	default:
		return out, "name a built-in report or give a custom spec"
	}
	if out.Visibility == "" {
		out.Visibility = "private"
	}
	out.Roles = []string{}
	switch out.Visibility {
	case "private", "workspace":
	case "roles":
		if len(req.Roles) == 0 || len(req.Roles) > 10 {
			return out, "share with between 1 and 10 roles"
		}
		known, err := s.db.ReportRoleNames(r.Context(), p.TenantID)
		if err != nil {
			return out, "the workspace's roles could not be read"
		}
		known = append(known, builtinRoleNames...)
		for _, role := range req.Roles {
			if !slices.Contains(known, role) {
				return out, fmt.Sprintf("unknown role %q", role)
			}
			if !slices.Contains(out.Roles, role) {
				out.Roles = append(out.Roles, role)
			}
		}
	default:
		return out, "visibility must be private, workspace or roles"
	}
	return out, ""
}

func savedReportAudit(r store.SavedReport) map[string]any {
	return map[string]any{
		"name": r.Name, "kind": r.Kind, "builtin_id": r.BuiltinID, "visibility": r.Visibility,
		"roles": r.Roles, "spec": r.Spec,
	}
}

func (s *Server) handleListSavedReports(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	list, err := s.db.ListSavedReports(r.Context(), p.TenantID, viewerOf(p))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"reports": list})
}

func (s *Server) handleCreateSavedReport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	var req savedReportRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	row, msg := s.validateSavedReport(r, p, req)
	if msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	row.TenantID, row.OwnerID = p.TenantID, p.UserID
	saved, err := s.db.CreateSavedReport(r.Context(), row)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "report.create", "saved_report", saved.ID.String(), savedReportAudit(saved))
	writeJSON(w, r, http.StatusCreated, saved)
}

// savedReportFor reads a saved report the caller may see, answering 404
// for one they may not.
func (s *Server) savedReportFor(w http.ResponseWriter, r *http.Request, p tenancy.Principal) (store.SavedReport, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "no such report")
		return store.SavedReport{}, false
	}
	rep, err := s.db.GetSavedReport(r.Context(), p.TenantID, id, viewerOf(p))
	if errors.Is(err, store.ErrSavedReportNotFound) {
		writeError(w, r, http.StatusNotFound, "no such report")
		return store.SavedReport{}, false
	}
	if err != nil {
		s.fail(w, r, err)
		return store.SavedReport{}, false
	}
	return rep, true
}

// mayChange: the owner, or an owner or admin for a report shared beyond
// its owner.
func mayChange(p tenancy.Principal, rep store.SavedReport) bool {
	return rep.OwnerID == p.UserID || (p.IsAdmin() && rep.Visibility != "private")
}

func (s *Server) handleGetSavedReport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	rep, ok := s.savedReportFor(w, r, p)
	if !ok {
		return
	}
	writeJSON(w, r, http.StatusOK, rep)
}

func (s *Server) handleUpdateSavedReport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	current, ok := s.savedReportFor(w, r, p)
	if !ok {
		return
	}
	if !mayChange(p, current) {
		writeError(w, r, http.StatusForbidden, "only the person who saved this report, or an owner or admin, can change it")
		return
	}
	var req savedReportRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	row, msg := s.validateSavedReport(r, p, req)
	if msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	if row.Kind != current.Kind {
		writeError(w, r, http.StatusBadRequest, "a saved report cannot change between built-in and custom; save a new one")
		return
	}
	row.ID, row.TenantID = current.ID, p.TenantID
	saved, err := s.db.UpdateSavedReport(r.Context(), row)
	if errors.Is(err, store.ErrSavedReportNotFound) {
		writeError(w, r, http.StatusNotFound, "no such report")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	detail := savedReportAudit(saved)
	detail["was"] = savedReportAudit(current)
	s.auditOn(r, p, "report.update", "saved_report", saved.ID.String(), detail)
	writeJSON(w, r, http.StatusOK, saved)
}

func (s *Server) handleDeleteSavedReport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	current, ok := s.savedReportFor(w, r, p)
	if !ok {
		return
	}
	if !mayChange(p, current) {
		writeError(w, r, http.StatusForbidden, "only the person who saved this report, or an owner or admin, can delete it")
		return
	}
	if err := s.db.DeleteSavedReport(r.Context(), p.TenantID, current.ID); err != nil {
		if errors.Is(err, store.ErrSavedReportNotFound) {
			writeError(w, r, http.StatusNotFound, "no such report")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "report.delete", "saved_report", current.ID.String(), savedReportAudit(current))
	w.WriteHeader(http.StatusNoContent)
}

// handleRunSavedReport runs a saved report for a period.
//
// POST /api/v1/reports/saved/{id}/run {from, to, compare}
func (s *Server) handleRunSavedReport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	rep, ok := s.savedReportFor(w, r, p)
	if !ok {
		return
	}
	var req runRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	period, err := reports.ParsePeriod(req.From, req.To, s.reports.Now())
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	def, err := reports.DefinitionOf(rep)
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	out, err := s.reports.Run(r.Context(), p.TenantID, def, period, req.Compare)
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, out)
}

// handleExportSavedReport is the download link for a saved report.
//
// GET /api/v1/reports/saved/{id}/export?format=&from=&to=&compare=
func (s *Server) handleExportSavedReport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	rep, ok := s.savedReportFor(w, r, p)
	if !ok {
		return
	}
	format := r.URL.Query().Get("format")
	if !reports.ValidFormat(format) {
		writeError(w, r, http.StatusBadRequest, "format must be csv, xlsx or pdf")
		return
	}
	period, compare, err := s.periodQuery(r)
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	def, err := reports.DefinitionOf(rep)
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	out, err := s.reports.Run(r.Context(), p.TenantID, def, period, compare)
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	s.exportOut(w, r, p, out, format, "saved_report", rep.ID.String())
}

// --- Share links and produced files --------------------------------------------

// handleShareSavedReport produces the report's file for a period and makes
// one expiring link to it, returned once (RP-2's share link, for reports).
//
// POST /api/v1/reports/saved/{id}/share {format, from, to, compare, days, label}
func (s *Server) handleShareSavedReport(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReportsAdmin(w, r)
	if !ok {
		return
	}
	rep, ok := s.savedReportFor(w, r, p)
	if !ok {
		return
	}
	var req struct {
		runRequest
		Days  int    `json:"days"`
		Label string `json:"label"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if !reports.ValidFormat(req.Format) {
		writeError(w, r, http.StatusBadRequest, "format must be csv, xlsx or pdf")
		return
	}
	if req.Days == 0 {
		st, err := s.db.GetReportPackSettings(r.Context(), p.TenantID)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		req.Days = st.LinkDays
	}
	label := strings.Join(strings.Fields(req.Label), " ")
	if label == "" {
		label = defaultShareLabel
	}
	if n := len([]rune(label)); n < 3 || n > maxShareLabelLen {
		writeError(w, r, http.StatusBadRequest, "say who the link is for in 3 to 120 characters, or leave it empty")
		return
	}
	period, err := reports.ParsePeriod(req.From, req.To, s.reports.Now())
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	by := p.UserID
	link, token, err := s.reports.Share(r.Context(), reports.ProduceRequest{
		TenantID: p.TenantID, Report: rep, Period: period, Compare: req.Compare, Format: req.Format,
		By: &by, ByLabel: p.Email,
	}, label, req.Days)
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	s.auditOn(r, p, "report.link_create", "saved_report", rep.ID.String(), map[string]any{
		"link": link.ID.String(), "run": link.RunID.String(), "label": label, "days": req.Days,
		"format": req.Format, "from": period.Out().From, "to": period.Out().To,
		"expires_at": link.ExpiresAt.Format(time.RFC3339),
	})
	path := reports.LinkPath + token
	body := map[string]any{"link": link, "path": path}
	if s.consoleBase != "" {
		body["url"] = strings.TrimRight(s.consoleBase, "/") + path
	}
	// The token is in this answer and nowhere else: never cached.
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, r, http.StatusCreated, body)
}

type reportFileRow struct {
	store.SavedReportRun
	PeriodFrom string `json:"period_from"`
	PeriodTo   string `json:"period_to"`
	SHA256Hex  string `json:"sha256"`
	Signed     bool   `json:"signed"`
}

func reportFileRowOf(run store.SavedReportRun) reportFileRow {
	return reportFileRow{SavedReportRun: run, PeriodFrom: run.PeriodFrom.Format(time.DateOnly),
		PeriodTo: run.PeriodTo.Format(time.DateOnly), SHA256Hex: hex.EncodeToString(run.SHA256),
		Signed: len(run.Signature) > 0}
}

// handleListReportFiles lists produced files of reports the caller may see.
//
// GET /api/v1/reports/files?report=<id>
func (s *Server) handleListReportFiles(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	reportID := uuid.Nil
	if raw := r.URL.Query().Get("report"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "report must be an id")
			return
		}
		reportID = id
	}
	runs, err := s.db.ListSavedReportRuns(r.Context(), p.TenantID, reportID, viewerOf(p), 200)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows := make([]reportFileRow, 0, len(runs))
	for _, run := range runs {
		rows = append(rows, reportFileRowOf(run))
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"files": rows})
}

func setReportFileHeaders(w http.ResponseWriter, run store.SavedReportRun) {
	w.Header().Set("Content-Type", reports.ContentType(run.Format))
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, reports.RunFilename(run)))
	w.Header().Set("X-Content-SHA256", hex.EncodeToString(run.SHA256))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The deployment signature, the same as a report pack's (G-83); absent
	// means the file was produced without a signing key.
	if len(run.Signature) > 0 {
		w.Header().Set("X-Report-Signature", base64.StdEncoding.EncodeToString(run.Signature))
		w.Header().Set("X-Report-Signer-Key", run.SignerKeyID)
	}
}

// handleDownloadReportFile serves exactly the file that was produced (and,
// for a schedule, sent), never a re-run.
func (s *Server) handleDownloadReportFile(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "no such file")
		return
	}
	run, err := s.db.GetSavedReportRunFile(r.Context(), p.TenantID, id, viewerOf(p))
	if errors.Is(err, store.ErrSavedReportRunNotFound) {
		writeError(w, r, http.StatusNotFound, "no such file")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "report.file_download", "saved_report", run.ReportID.String(), map[string]any{
		"file": run.ID.String(), "format": run.Format,
	})
	setReportFileHeaders(w, run)
	w.Header().Set("Cache-Control", "private, no-store")
	_, _ = w.Write(run.File)
}

func (s *Server) handleListReportLinks(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	links, err := s.db.ListSavedReportLinks(r.Context(), p.TenantID, viewerOf(p), 200)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"links": links})
}

// handleRevokeReportLink stops a link working at once.
func (s *Server) handleRevokeReportLink(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReportsAdmin(w, r)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "no such link")
		return
	}
	link, err := s.db.RevokeSavedReportLink(r.Context(), p.TenantID, id, viewerOf(p), time.Now().UTC())
	switch {
	case errors.Is(err, store.ErrSavedReportNotFound):
		writeError(w, r, http.StatusNotFound, "no such link")
		return
	case errors.Is(err, store.ErrSavedReportLinkRevoked):
		writeError(w, r, http.StatusConflict, "this link is already revoked")
		return
	case err != nil:
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "report.link_revoke", "saved_report", link.ReportID.String(), map[string]any{
		"link": link.ID.String(), "recipient": link.Recipient, "downloads": link.Downloads,
	})
	writeJSON(w, r, http.StatusOK, link)
}

// handleRedeemReportLink serves the file a link points at while the link is
// live, and records the download in the issuing workspace's audit log. With
// no record of the download, the file is not served.
func (s *Server) handleRedeemReportLink(w http.ResponseWriter, r *http.Request) {
	token := r.PathValue("token")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if len(token) < 20 || len(token) > 100 {
		http.Error(w, "This link is not valid.", http.StatusNotFound)
		return
	}
	tenantID, link, run, err := s.db.RedeemSavedReportLink(r.Context(), reportpack.LinkTokenHash(token), time.Now())
	switch {
	case errors.Is(err, store.ErrSavedReportLinkExpired):
		http.Error(w, "This link has expired. Ask the sender for a new one.", http.StatusGone)
		return
	case errors.Is(err, store.ErrSavedReportLinkRevoked):
		http.Error(w, "The sender has withdrawn this link. Ask them for a new one.", http.StatusGone)
		return
	case errors.Is(err, store.ErrSavedReportRunNotFound):
		http.Error(w, "This link is not valid, or the file is no longer kept.", http.StatusNotFound)
		return
	case err != nil:
		s.log.Error("report link redeem failed", "err", err)
		http.Error(w, "Something went wrong. Try again later.", http.StatusInternalServerError)
		return
	}
	detail, _ := json.Marshal(map[string]any{
		"link": link.ID.String(), "recipient": link.Recipient, "file": run.ID.String(),
		"downloads": link.Downloads,
	})
	if _, err := s.db.AppendAudit(r.Context(), store.AuditEntry{
		TenantID: tenantID, Action: "report.link_download", TargetType: "saved_report",
		TargetID: run.ReportID.String(), Detail: detail, IP: clientIP(r), UserAgent: r.UserAgent(),
	}); err != nil {
		s.log.Error("report link audit failed; not serving the file", "err", err)
		http.Error(w, "Something went wrong. Try again later.", http.StatusInternalServerError)
		return
	}
	setReportFileHeaders(w, run)
	_, _ = w.Write(run.File)
}

// --- Schedules ------------------------------------------------------------------

type savedScheduleRequest struct {
	ReportID   string   `json:"report_id"`
	Cadence    string   `json:"cadence"`
	Delivery   string   `json:"delivery"`
	Format     string   `json:"format"`
	Recipients []string `json:"recipients"`
	Compare    *bool    `json:"compare"`
	Enabled    *bool    `json:"enabled"`
}

func (req *savedScheduleRequest) validate() string {
	if !reportpack.ValidCadence(req.Cadence) {
		return "cadence must be weekly, monthly or quarterly"
	}
	if req.Delivery != reportpack.DeliverEmail && req.Delivery != reportpack.DeliverLink &&
		req.Delivery != reportpack.DeliverDownload {
		return "delivery must be email, link or download"
	}
	if req.Format == "" {
		req.Format = reports.FormatPDF
	}
	if !reports.ValidFormat(req.Format) {
		return "format must be csv, xlsx or pdf"
	}
	seen := map[string]bool{}
	clean := []string{}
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
	if req.Delivery != reportpack.DeliverDownload && len(clean) == 0 {
		return "email delivery needs at least one recipient"
	}
	req.Recipients = clean
	return ""
}

func savedScheduleAudit(sc store.SavedReportSchedule) map[string]any {
	return map[string]any{
		"report": sc.ReportID.String(), "report_name": sc.ReportName, "cadence": sc.Cadence,
		"delivery": sc.Delivery, "format": sc.Format, "recipients": sc.Recipients,
		"compare": sc.Compare, "enabled": sc.Enabled,
	}
}

func (s *Server) handleListSavedReportSchedules(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReports(w, r)
	if !ok {
		return
	}
	list, err := s.db.ListSavedReportSchedules(r.Context(), p.TenantID, viewerOf(p))
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"schedules": list})
}

func (s *Server) handleCreateSavedReportSchedule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReportsAdmin(w, r)
	if !ok {
		return
	}
	var req savedScheduleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if msg := req.validate(); msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	reportID, err := uuid.Parse(req.ReportID)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "report_id must name a saved report")
		return
	}
	// The report must be one the scheduler may see: a private report of
	// someone else's is not found.
	rep, err := s.db.GetSavedReport(r.Context(), p.TenantID, reportID, viewerOf(p))
	if errors.Is(err, store.ErrSavedReportNotFound) {
		writeError(w, r, http.StatusNotFound, "no such report")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	by := p.UserID
	compare := req.Compare == nil || *req.Compare
	sc, err := s.db.CreateSavedReportSchedule(r.Context(), store.SavedReportSchedule{
		TenantID: p.TenantID, ReportID: rep.ID, Cadence: req.Cadence, Delivery: req.Delivery, Format: req.Format,
		Recipients: req.Recipients, Compare: compare, Enabled: true,
		NextRunAt: reportpack.NextRun(req.Cadence, time.Now()), CreatedBy: &by,
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "report_schedule.create", "saved_report", rep.ID.String(), savedScheduleAudit(sc))
	writeJSON(w, r, http.StatusCreated, sc)
}

// scheduleFor reads a schedule of a report the caller may see.
func (s *Server) scheduleFor(w http.ResponseWriter, r *http.Request, p tenancy.Principal) (store.SavedReportSchedule, bool) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeError(w, r, http.StatusNotFound, "no such schedule")
		return store.SavedReportSchedule{}, false
	}
	sc, err := s.db.GetSavedReportSchedule(r.Context(), p.TenantID, id, viewerOf(p))
	if errors.Is(err, store.ErrSavedReportScheduleNotFound) {
		writeError(w, r, http.StatusNotFound, "no such schedule")
		return store.SavedReportSchedule{}, false
	}
	if err != nil {
		s.fail(w, r, err)
		return store.SavedReportSchedule{}, false
	}
	return sc, true
}

func (s *Server) handleUpdateSavedReportSchedule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReportsAdmin(w, r)
	if !ok {
		return
	}
	current, ok := s.scheduleFor(w, r, p)
	if !ok {
		return
	}
	var req savedScheduleRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if msg := req.validate(); msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	enabled, compare := current.Enabled, current.Compare
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.Compare != nil {
		compare = *req.Compare
	}
	next := current.NextRunAt
	// A new cadence, or a schedule switched back on, runs at the next
	// boundary from now, not a stale one (the report-pack rule).
	if req.Cadence != current.Cadence || (enabled && !current.Enabled) {
		next = reportpack.NextRun(req.Cadence, time.Now())
	}
	sc, err := s.db.UpdateSavedReportSchedule(r.Context(), store.SavedReportSchedule{
		ID: current.ID, TenantID: p.TenantID, Cadence: req.Cadence, Delivery: req.Delivery, Format: req.Format,
		Recipients: req.Recipients, Compare: compare, Enabled: enabled, NextRunAt: next,
	})
	if errors.Is(err, store.ErrSavedReportScheduleNotFound) {
		writeError(w, r, http.StatusNotFound, "no such schedule")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	detail := savedScheduleAudit(sc)
	detail["was"] = savedScheduleAudit(current)
	s.auditOn(r, p, "report_schedule.update", "saved_report", sc.ReportID.String(), detail)
	writeJSON(w, r, http.StatusOK, sc)
}

func (s *Server) handleDeleteSavedReportSchedule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReportsAdmin(w, r)
	if !ok {
		return
	}
	current, ok := s.scheduleFor(w, r, p)
	if !ok {
		return
	}
	if err := s.db.DeleteSavedReportSchedule(r.Context(), p.TenantID, current.ID); err != nil {
		if errors.Is(err, store.ErrSavedReportScheduleNotFound) {
			writeError(w, r, http.StatusNotFound, "no such schedule")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "report_schedule.delete", "saved_report", current.ReportID.String(), savedScheduleAudit(current))
	w.WriteHeader(http.StatusNoContent)
}

// handleRunSavedReportSchedule runs a schedule now, for the period that
// ended yesterday, delivered as the schedule delivers; its next run does
// not move (RP-3's run-now).
func (s *Server) handleRunSavedReportSchedule(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireReportsAdmin(w, r)
	if !ok {
		return
	}
	sc, ok := s.scheduleFor(w, r, p)
	if !ok {
		return
	}
	by := p.UserID
	run, delivery, err := s.reports.RunSchedule(r.Context(), sc, s.reports.Now(), &by, p.Email)
	if err != nil {
		s.reportError(w, r, err)
		return
	}
	msg := ""
	if delivery != nil {
		msg = delivery.Error()
	}
	if err := s.db.SetSavedReportScheduleError(r.Context(), p.TenantID, sc.ID, msg); err != nil {
		s.log.Warn("report schedule run-now result not recorded", "schedule", sc.ID, "err", err)
	}
	detail := savedScheduleAudit(sc)
	detail["file"] = run.ID.String()
	body := map[string]any{"file": reportFileRowOf(run)}
	if delivery != nil {
		detail["delivery_error"] = msg
		body["delivery_error"] = msg
	}
	s.auditOn(r, p, "report_schedule.run", "saved_report", sc.ReportID.String(), detail)
	writeJSON(w, r, http.StatusCreated, body)
}
