package api

import (
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/patch/pdf"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// gaps-p8, GC2: audit enrichment, stats and export.
//
// Every new audit row carries the actor's role, address and client (from the
// request, see serveAuthenticated), a result, a sensitive flag and, where the
// writer recorded them, the state before and after. They are covered by the
// hash chain as hash version 2; rows written before stay version 1 and verify
// exactly as they always did (store.auditRowHash).

func (s *Server) p8AuditRoutes() {
	s.mux.Handle("GET /api/v1/audit/stats", s.authenticated(s.handleAuditStats))
	s.mux.Handle("GET /api/v1/audit/actors", s.authenticated(s.handleAuditActors))
	s.mux.Handle("GET /api/v1/audit/export.csv", s.authenticated(s.handleAuditExportCSV))
	s.mux.Handle("GET /api/v1/audit/export.pdf", s.authenticated(s.handleAuditExportPDF))
	s.mux.Handle("POST /api/v1/audit/verify", s.authenticated(s.handleVerifyAuditRecorded))
}

// auditChange is auditOn with the changed state recorded beside the detail:
// before and after are what the Audit log's "Before → after" panel shows.
// Either may be nil (a creation has no before, a deletion no after). Best
// effort, like auditOn.
func (s *Server) auditChange(r *http.Request, p tenancy.Principal, action, targetType, target string,
	detail map[string]any, before, after any) {
	if p.ElevationGrantID != uuid.Nil {
		withGrant := make(map[string]any, len(detail)+1)
		for k, v := range detail {
			withGrant[k] = v
		}
		withGrant["elevation_grant"] = p.ElevationGrantID.String()
		detail = withGrant
	}
	if stepUp := stepUpAuditDetail(r.Context()); stepUp != nil {
		withStepUp := make(map[string]any, len(detail)+1)
		for k, v := range detail {
			withStepUp[k] = v
		}
		withStepUp["step_up"] = stepUp
		detail = withStepUp
	}
	detail = withReplayAudit(r.Context(), detail)
	body := []byte("{}")
	if detail != nil {
		if b, err := json.Marshal(detail); err == nil {
			body = b
		}
	}
	marshal := func(v any) json.RawMessage {
		if v == nil {
			return nil
		}
		b, err := json.Marshal(v)
		if err != nil || string(b) == "null" {
			return nil
		}
		return b
	}
	if _, err := s.db.AppendAudit(r.Context(), store.AuditEntry{
		TenantID: p.TenantID, ActorID: &p.UserID, ActorEmail: p.Email,
		Action: action, TargetType: targetType, TargetID: target, Detail: body,
		Before: marshal(before), After: marshal(after),
	}); err != nil {
		s.log.Error("audit entry lost: the change was made but its audit row was not written",
			"action", action, "tenant", p.TenantID, "request_id", RequestIDFrom(r.Context()), "err", err)
	}
}

// auditFilterFromQuery reads the Audit log's filters from a query string.
// The list, the export and the stats share it.
//
//	action=a&action=b (or actions=a,b)  any of these actions
//	actor= target_type= target_id=      exact matches
//	since= until=                       RFC 3339
//	before= / after=                    seq cursors (after reads oldest first)
//	order=asc                           oldest first from the beginning
//	order=desc                          the export only: newest first
//	result=success|denied|failed
//	sensitive=true|false
//	q=                                  substring of what the log shows (AuditFilter.Query)
//	q_actions=a,b                       actions whose console sentence contains q
func auditFilterFromQuery(r *http.Request) (store.AuditFilter, string) {
	q := r.URL.Query()
	f := store.AuditFilter{
		ActorEmail: q.Get("actor"),
		TargetType: q.Get("target_type"),
		TargetID:   q.Get("target_id"),
		Query:      q.Get("q"),
	}
	for _, a := range q["action"] {
		if a = strings.TrimSpace(a); a != "" {
			f.Actions = append(f.Actions, a)
		}
	}
	for _, a := range strings.Split(q.Get("actions"), ",") {
		if a = strings.TrimSpace(a); a != "" {
			f.Actions = append(f.Actions, a)
		}
	}
	if len(f.Actions) > 50 {
		return f, "at most 50 actions"
	}
	if len(f.Query) > 200 {
		return f, "q is too long"
	}
	for _, a := range strings.Split(q.Get("q_actions"), ",") {
		if a = strings.TrimSpace(a); a != "" && len(a) <= 100 {
			f.QueryActions = append(f.QueryActions, a)
		}
	}
	if len(f.QueryActions) > 300 {
		return f, "at most 300 q_actions"
	}
	switch res := q.Get("result"); res {
	case "", "success", "denied", "failed":
		f.Result = res
	default:
		return f, "result must be success, denied or failed"
	}
	switch q.Get("sensitive") {
	case "":
	case "true":
		t := true
		f.Sensitive = &t
	case "false":
		v := false
		f.Sensitive = &v
	default:
		return f, "sensitive must be true or false"
	}
	for _, tf := range []struct {
		name string
		dst  **time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		raw := q.Get(tf.name)
		if raw == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			return f, tf.name + " must be RFC3339"
		}
		*tf.dst = &t
	}
	for _, cf := range []struct {
		name string
		dst  **int64
	}{{"before", &f.Before}, {"after", &f.After}} {
		raw := q.Get(cf.name)
		if raw == "" {
			continue
		}
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return f, cf.name + " must be a sequence number"
		}
		*cf.dst = &n
	}
	if f.Before != nil && f.After != nil {
		return f, "use before or after, not both"
	}
	f.Ascending = q.Get("order") == "asc" || f.After != nil
	// Only the export reads this; see store.AuditFilter.NewestFirst.
	f.NewestFirst = q.Get("order") == "desc"
	return f, ""
}

// handleAuditActors lists every person the tenant's log names as an actor,
// for the Actor filter.
//
// GET /api/v1/audit/actors → {actors: [email...]}
func (s *Server) handleAuditActors(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	actors, err := s.db.AuditActors(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if actors == nil {
		actors = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"actors": actors})
}

// handleAuditStats is the Audit log's stat band.
//
// GET /api/v1/audit/stats?since=   (default: 30 days ago)
func (s *Server) handleAuditStats(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	since := time.Now().Add(-30 * 24 * time.Hour)
	if raw := r.URL.Query().Get("since"); raw != "" {
		t, err := time.Parse(time.RFC3339Nano, raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "since must be RFC3339")
			return
		}
		since = t
	}
	st, err := s.db.AuditStatsSince(r.Context(), p.TenantID, since)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	last, err := s.db.LastAuditVerification(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	body := map[string]any{
		"since":     since.UTC().Format(time.RFC3339),
		"entries":   st.Entries,
		"actors":    st.Actors,
		"sensitive": st.Sensitive,
		"total":     st.Total,
		"head_seq":  st.HeadSeq,
	}
	if last != nil {
		body["last_verification"] = last
	}
	writeJSON(w, r, http.StatusOK, body)
}

// handleVerifyAuditRecorded verifies the chain and records the check, so the
// stat band can say when and how far it was last verified.
//
// POST /api/v1/audit/verify  → {verified, rows_checked, head_seq, verified_at, detail?}
func (s *Server) handleVerifyAuditRecorded(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	v, err := s.db.VerifyAndRecordAuditChain(r.Context(), p.TenantID, p.Email)
	if err != nil && v.Detail == "" {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"verified": v.Verified, "rows_checked": v.RowsChecked, "head_seq": v.HeadSeq,
		"verified_at": v.VerifiedAt.Format(time.RFC3339), "detail": v.Detail,
	})
}

// auditCSVHeader is the export's column order. seq, prev_hash and row_hash
// are there so a copy can be re-verified away from the product.
var auditCSVHeader = []string{
	"seq", "occurred_at", "actor", "actor_role", "action", "target_type", "target_id",
	"result", "sensitive", "ip", "user_agent", "detail", "before", "after",
	"hash_version", "prev_hash", "row_hash",
}

// csvSafe (gaps_p2.go) keeps a spreadsheet from reading a cell as a formula.

// handleAuditExportCSV downloads the filtered entries as CSV, oldest first
// (newest first with order=desc, as the console's default view reads), with
// each entry's hashes. The export itself is audited.
//
// GET /api/v1/audit/export.csv?<the list's filters>
func (s *Server) handleAuditExportCSV(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	filter, msg := auditFilterFromQuery(r)
	if msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	// Record the export before the file leaves, with the filters it used.
	s.auditOn(r, p, "audit.export", "audit_log", "", map[string]any{
		"filters": r.URL.RawQuery,
	})

	name := fmt.Sprintf("audit-log-%s.csv", viewerNow(r).Format("2006-01-02"))
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	cw := csv.NewWriter(w)
	_ = cw.Write(auditCSVHeader)
	n, err := s.db.ExportAuditEntries(r.Context(), p.TenantID, filter, func(e store.AuditEntry) error {
		return cw.Write([]string{
			strconv.FormatInt(e.Seq, 10), e.OccurredAt.UTC().Format(time.RFC3339Nano),
			csvSafe(e.ActorEmail), e.ActorRole, e.Action, csvSafe(e.TargetType), csvSafe(e.TargetID),
			e.Result, strconv.FormatBool(e.Sensitive), e.IP, csvSafe(e.UserAgent),
			string(e.Detail), string(e.Before), string(e.After),
			strconv.Itoa(int(e.HashVersion)), hex.EncodeToString(e.PrevHash), hex.EncodeToString(e.RowHash),
		})
	})
	if err != nil {
		// Headers are gone; the truncated file is the signal, and the log
		// says why.
		s.log.Warn("audit export failed", "err", err, "written", n)
	}
	if n >= store.AuditExportMax {
		_ = cw.Write([]string{"# truncated at " + strconv.Itoa(store.AuditExportMax) +
			" entries; export a narrower date range for the rest"})
	}
	cw.Flush()
}

// handleAuditExportPDF renders the filtered audit log entries as an A4 PDF
// table for auditor review (R3, G-82).
//
// GET /api/v1/audit/export.pdf?<the list's filters>
func (s *Server) handleAuditExportPDF(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAuditor(w, r)
	if !ok {
		return
	}
	filter, msg := auditFilterFromQuery(r)
	if msg != "" {
		writeError(w, r, http.StatusBadRequest, msg)
		return
	}
	s.auditOn(r, p, "audit.export", "audit_log", "", map[string]any{
		"format":  "pdf",
		"filters": r.URL.RawQuery,
	})

	now := viewerNow(r)
	doc := pdf.New(pdf.Info{
		Title:   "Audit Log Export",
		Author:  "DSS ONE",
		Subject: "Tamper-evident Audit Log",
		Created: now,
	}, "DSS ONE Audit Log · "+now.Format("2006-01-02"))
	doc.Heading(1, "Audit Log Export")
	doc.Paragraph("Generated "+now.UTC().Format(time.RFC3339)+" · Hash-chained tamper-evident records.", pdf.Body)

	var rows [][]pdf.Cell
	const maxPDFRows = 1000
	_, err := s.db.ExportAuditEntries(r.Context(), p.TenantID, filter, func(e store.AuditEntry) error {
		if len(rows) >= maxPDFRows {
			return nil
		}
		actor := e.ActorEmail
		if actor == "" {
			actor = "system"
		}
		target := strings.TrimSpace(e.TargetType + " " + e.TargetID)
		rows = append(rows, []pdf.Cell{
			{Text: strconv.FormatInt(e.Seq, 10), Mono: true},
			{Text: e.OccurredAt.UTC().Format("2006-01-02 15:04"), Mono: true},
			{Text: actor},
			{Text: e.Action, Mono: true},
			{Text: target},
			{Text: e.Result},
		})
		return nil
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	doc.Table(pdf.Table{
		Columns: []pdf.Column{
			{Header: "Seq", Weight: 0.6},
			{Header: "When (UTC)", Weight: 1.5},
			{Header: "Actor", Weight: 1.8},
			{Header: "Action", Weight: 1.8},
			{Header: "Target", Weight: 1.8},
			{Header: "Result", Weight: 0.8},
		},
		Rows:  rows,
		Zebra: true,
		Size:  7.5,
	})
	raw, err := doc.Bytes()
	if err != nil {
		s.fail(w, r, err)
		return
	}
	name := fmt.Sprintf("audit-log-%s.pdf", now.Format("2006-01-02"))
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(raw)
}
