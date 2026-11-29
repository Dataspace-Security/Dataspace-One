package api

import (
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Data-subject access requests -- see internal/server/store/dsar.go for the
// scope this deliberately does and does not cover.

type dsarRequest struct {
	Identifier string `json:"identifier"`
}

// dsarCategory is one line of the readable summary.
type dsarCategory struct {
	Key       string `json:"key"`
	Label     string `json:"label"`
	Count     int    `json:"count"`
	Truncated bool   `json:"truncated"`
}

// dsarSummary is the export in a form a person can read: what was found, by
// category, and a plain-text version to hand to the data principal.
type dsarSummary struct {
	Categories []dsarCategory `json:"categories"`
	Text       string         `json:"text"`
}

func (s *Server) readSubject(w http.ResponseWriter, r *http.Request) (tenancy.Principal, store.SubjectRecord, bool) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return p, store.SubjectRecord{}, false
	}
	var req dsarRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return p, store.SubjectRecord{}, false
	}
	identifier := strings.ToLower(strings.TrimSpace(req.Identifier))
	if identifier == "" {
		writeError(w, r, http.StatusBadRequest, "identifier is required")
		return p, store.SubjectRecord{}, false
	}
	rec, err := s.db.FindSubjectData(r.Context(), p.TenantID, identifier)
	if err != nil {
		s.fail(w, r, err)
		return p, store.SubjectRecord{}, false
	}
	return p, rec, true
}

// handleDSARExport finds and returns everything this tenant's database holds
// about one person, for a data-subject access request.
//
// POST, not GET: the identifier is an email address, and a GET would land it
// in server access logs and any intermediary proxy's URL logging the same
// way a password in a query string would. Admin-only -- requireAdmin rather
// than requireAuditor, unlike this file's sibling audit/compliance reads:
// this assembles a dossier on one named person (their incidents, their
// investigation notes, their audit trail) rather than aggregate governance
// metrics, which is a narrower and more sensitive read than the audit log
// itself, in the same spirit as requireAuditor's own doc comment about what
// an analyst is deliberately kept outside of.
//
// ?download=1 sends the same JSON as an attachment, the file to hand over.
func (s *Server) handleDSARExport(w http.ResponseWriter, r *http.Request) {
	p, rec, ok := s.readSubject(w, r)
	if !ok {
		return
	}

	body, summary := dsarExportBody(rec)

	// Searching for a person is itself sensitive metadata worth recording
	// even when nothing matches -- an admin building a dossier on a
	// colleague is exactly the pattern this audit entry exists to surface.
	detail := map[string]any{"account_found": rec.Account != nil, "truncated": rec.Truncated}
	for _, c := range summary.Categories {
		detail[c.Key] = c.Count
	}
	s.auditOn(r, p, "dsar.export", "subject", rec.Identifier, detail)
	// gaps-p8 (GC10): the request log behind "data requests · 90 days".
	s.recordDSARRequest(r, p, rec.Identifier, store.DSARKindExport, store.DSAROutcomeExported, dsarRowCount(summary))

	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="dsar-%s.json"`,
			rec.GeneratedAt.Format(time.DateOnly)))
	}
	writeJSON(w, r, http.StatusOK, body)
}

// dsarExportBody is the export as the console and the ZIP carry it.
func dsarExportBody(rec store.SubjectRecord) (map[string]any, dsarSummary) {
	var account *userRow
	if rec.Account != nil {
		account = &userRow{
			ID: rec.Account.ID.String(), Email: rec.Account.Email,
			DisplayName: rec.Account.DisplayName, Role: rec.Account.Role,
			MayViewEvidence: rec.Account.MayViewEvidence, Disabled: rec.Account.Disabled,
		}
	}

	// Mirrors handleListAudit's own auditRow shape (audit.go), so the same
	// entry looks the same whether read from the audit log directly or
	// found here as part of a subject's dossier.
	auditRows := make([]auditRow, 0, len(rec.AuditEntries))
	for _, e := range rec.AuditEntries {
		auditRows = append(auditRows, auditRow{
			Seq: e.Seq, OccurredAt: e.OccurredAt.Format(time.RFC3339Nano),
			Actor: e.ActorEmail, Action: e.Action,
			TargetType: e.TargetType, TargetID: e.TargetID,
			Detail: e.Detail, RowHash: hex.EncodeToString(e.RowHash),
		})
	}

	summary := summariseSubject(rec, account != nil)
	return map[string]any{
		"identifier": rec.Identifier, "generated_at": rec.GeneratedAt.Format(time.RFC3339Nano),
		"coverage_note": rec.CoverageNote, "account": account,
		"events": rec.Events, "incidents": rec.Incidents,
		"incident_notes": rec.IncidentNotes, "approval_requests": rec.ApprovalRequests,
		"audit_entries": auditRows, "truncated": rec.Truncated,
		"exception_grants":       rec.ExceptionGrants,
		"false_positive_reports": rec.FalsePositiveReports,
		"adaptive_escalations":   rec.AdaptiveEscalations,
		"incident_tags":          rec.IncidentTags,
		"pseudonym_reveals":      rec.PseudonymReveals,
		"tamper_reports":         rec.TamperReports,
		"mail_check_events":      rec.MailCheckEvents,
		"erasures":               rec.Erasures,
		"summary":                summary,
	}, summary
}

// handleDSARSummary returns the readable summary alone, as a text file: the
// version of the export a data principal can read without a JSON viewer.
func (s *Server) handleDSARSummary(w http.ResponseWriter, r *http.Request) {
	p, rec, ok := s.readSubject(w, r)
	if !ok {
		return
	}
	summary := summariseSubject(rec, rec.Account != nil)
	s.auditOn(r, p, "dsar.summary", "subject", rec.Identifier, map[string]any{"categories": len(summary.Categories)})
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="dsar-summary-%s.txt"`,
		rec.GeneratedAt.Format(time.DateOnly)))
	w.Header().Set("Cache-Control", "private, no-store")
	_, _ = w.Write([]byte(summary.Text))
}

// summariseSubject counts each category and writes the plain-language
// summary. Every category is listed, including the empty ones: "none found"
// is an answer the data principal is owed.
func summariseSubject(rec store.SubjectRecord, hasAccount bool) dsarSummary {
	truncated := map[string]bool{}
	for _, t := range rec.Truncated {
		truncated[t] = true
	}
	cats := []dsarCategory{
		{"events", "Policy events (what happened, when, on which device and channel)", len(rec.Events), false},
		{"mail_check_events", "  of which: email checks by the Outlook add-in", len(rec.MailCheckEvents), false},
		{"incidents", "Incidents opened from those events", len(rec.Incidents), false},
		{"incident_tags", "Tags on those incidents", len(rec.IncidentTags), false},
		{"pseudonym_reveals", "Times an analyst was shown your name on a case while names were hidden", len(rec.PseudonymReveals), false},
		{"incident_notes", "Investigation notes you wrote", len(rec.IncidentNotes), false},
		{"approval_requests", "Exception requests you made", len(rec.ApprovalRequests), false},
		{"exception_grants", "Exceptions granted to you", len(rec.ExceptionGrants), false},
		{"false_positive_reports", "False-positive reports you made, with your comments", len(rec.FalsePositiveReports), false},
		{"adaptive_escalations", "Temporary stricter blocks after repeated overrides", len(rec.AdaptiveEscalations), false},
		{"tamper_reports", "Tamper-protection reports from devices you used", len(rec.TamperReports), false},
		{"audit_entries", "Actions you took in the console (audit log)", len(rec.AuditEntries), false},
	}
	for i := range cats {
		cats[i].Truncated = truncated[cats[i].Key]
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Data held by DSS ONE about %s\n", rec.Identifier)
	fmt.Fprintf(&b, "Prepared %s UTC\n\n", rec.GeneratedAt.UTC().Format("2 January 2006 15:04"))
	if hasAccount {
		b.WriteString("You have a console account in this workspace.\n\n")
	} else {
		b.WriteString("You have no console account in this workspace.\n\n")
	}
	b.WriteString("What was found:\n")
	for _, c := range cats {
		line := fmt.Sprintf("- %s: %d", strings.TrimSpace(c.Label), c.Count)
		if c.Key == "mail_check_events" {
			line = fmt.Sprintf("    of these, email checks by the Outlook add-in: %d", c.Count)
		}
		if c.Truncated {
			line += " (more exist than one export lists; ask for the rest)"
		}
		b.WriteString(line + "\n")
	}
	if len(rec.Erasures) > 0 {
		last := rec.Erasures[0]
		fmt.Fprintf(&b, "\nErasure of this address was requested %d time(s) before, most recently on %s.\n",
			len(rec.Erasures), last.ErasedAt.UTC().Format("2 January 2006"))
		if last.Withheld != nil {
			b.WriteString(erasureWithheldText(last))
		} else {
			b.WriteString("Anything listed above was recorded after that, or could not be linked to the address then.\n")
		}
	}
	b.WriteString("\nWhat DSS ONE records: policy events only -- which policy matched, the kinds of data " +
		"found, a masked snippet, the channel and the destination. It never records screens, keystrokes, " +
		"browsing history, location or the list of programs you run.\n")
	b.WriteString("\nWhat this export does not include: the masked match evidence itself (it is about the " +
		"records that matched, not about you) and " + rec.CoverageNote + ".\n")
	b.WriteString("\nThe full detail is in the accompanying JSON file.\n")
	return dsarSummary{Categories: cats, Text: b.String()}
}

// erasureWithheldText is the export summary's account of an erasure request
// made while a legal hold was in force: that the data was kept because of
// the hold, how much of each kind, and that a request after the hold is
// released erases it. Never the hold's reason: the record does not carry it.
func erasureWithheldText(e store.SubjectErasure) string {
	w := e.Withheld
	erased := 0
	for _, n := range e.Counts {
		erased += n
	}
	var b strings.Builder
	fmt.Fprintf(&b, "That request was made while a legal hold (set on %s) was in force for this workspace, so ",
		w.HoldSince.UTC().Format("2 January 2006"))
	if erased == 0 {
		b.WriteString("nothing was erased: your data was kept because of the legal hold.")
	} else {
		// A record from before a hold kept everything: part was erased.
		b.WriteString("part of your data was kept because of the legal hold rather than erased.")
	}
	var kept []string
	for _, c := range []struct {
		n     int
		label string
	}{
		{w.Events, "policy event(s)"},
		{w.Incidents, "incident(s)"},
		{w.IncidentNotes, "investigation note(s)"},
		{w.ApprovalRequests, "exception request(s)"},
		{w.ExceptionGrants, "exception grant(s)"},
		{w.FalsePositiveReports, "false-positive report comment(s)"},
		{w.AdaptiveEscalations, "temporary stricter block(s)"},
		{w.TamperReports, "tamper-protection report(s)"},
		{w.CleanupTasks, "clean-up task(s)"},
		{w.RemoteSessions, "remote session(s)"},
	} {
		if c.n > 0 {
			kept = append(kept, fmt.Sprintf("%d %s", c.n, c.label))
		}
	}
	if len(kept) > 0 {
		b.WriteString(" Kept: " + strings.Join(kept, ", ") + ".")
	}
	b.WriteString(" It is listed above, and is erased if erasure is requested again after the hold is released.\n")
	return b.String()
}

// handleDSARErase redacts identifier out of every free-text column that
// names them -- the harder half of DSAR, see internal/server/store/dsar.go
// for exactly which columns and why audit_log stays out of scope
// permanently, not just for this endpoint. While the tenant has a legal hold
// in force it erases nothing: the response's erased.withheld says what was
// kept, per category, and why.
//
// Same POST-with-a-body, admin-only shape as handleDSARExport, and for the
// same reasons -- this is a narrower, more consequential action than either
// requireAuditor's read-only governance views or the export above: it
// changes data, irreversibly, on one named person.
//
// The audit chain is kept intact: nothing in it is rewritten. The erasure is
// recorded beside it (dsar_erasures) and as a dsar.erase entry whose target
// is the identifier's hash, not the identifier -- writing the erased address
// into a new, permanent row would undo the erasure it records.
func (s *Server) handleDSARErase(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireAdmin(w, r)
	if !ok {
		return
	}

	var req dsarRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	identifier := strings.ToLower(strings.TrimSpace(req.Identifier))
	if identifier == "" {
		writeError(w, r, http.StatusBadRequest, "identifier is required")
		return
	}

	by := p.UserID
	counts, err := s.db.EraseSubjectDataBy(r.Context(), p.TenantID, identifier, &by)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	// The counts are exactly what changed -- safe to audit in full, unlike
	// the export's own entry, which only ever recorded how many rows a
	// search found, never their content.
	detail := map[string]any{
		"events": counts.Events, "incidents": counts.Incidents,
		"incident_notes": counts.IncidentNotes, "approval_requests": counts.ApprovalRequests,
		"exception_grants": counts.ExceptionGrants, "false_positive_reports": counts.FalsePositiveReports,
		"adaptive_escalations": counts.AdaptiveEscalations, "tamper_reports": counts.TamperReports,
	}
	// While a legal hold is in force erasure erases nothing; the entry says
	// what was kept and why rather than reading as an erasure that found
	// nothing.
	if counts.Withheld != nil {
		detail["withheld"] = counts.Withheld
	}
	s.auditOn(r, p, "dsar.erase", "subject_hash", hex.EncodeToString(store.SubjectHash(p.TenantID, identifier)), detail)
	// gaps-p8 (GC10): the request log. An erasure that ran leaves the
	// person unnamed there; one a hold withheld names them, as the hold
	// keeps everything else that does.
	if counts.Withheld != nil {
		kept := counts.Withheld
		s.recordDSARRequest(r, p, identifier, store.DSARKindErase, store.DSAROutcomeWithheld,
			int64(kept.Events+kept.Incidents+kept.IncidentNotes+kept.ApprovalRequests+kept.ExceptionGrants+
				kept.FalsePositiveReports+kept.AdaptiveEscalations+kept.TamperReports+kept.CleanupTasks+kept.RemoteSessions))
	} else {
		s.recordDSARRequest(r, p, identifier, store.DSARKindErase, store.DSAROutcomeErased,
			int64(counts.Events+counts.Incidents+counts.IncidentNotes+counts.ApprovalRequests+
				counts.ExceptionGrants+counts.FalsePositiveReports+counts.AdaptiveEscalations+
				counts.TamperReports+counts.CleanupTasks+counts.RemoteSessions))
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"identifier": identifier, "erased": counts,
		"audit_note": "the audit log was not rewritten; this erasure is recorded beside it, so its hash chain still verifies",
	})
}
