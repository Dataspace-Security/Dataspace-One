package api

import (
	"encoding/hex"
	"net/http"
	"strings"
	"time"
)

// Data-subject access requests -- see internal/server/store/dsar.go for the
// scope this deliberately does and does not cover.

type dsarRequest struct {
	Identifier string `json:"identifier"`
}

// dsarAccount is a tagged view of store.User for this response. store.User
// itself carries no json tags -- handleListUsers ships the bare Go field
// names for the same reason nobody has fixed it yet -- but this is a new
// endpoint, so it gets a stable wire format from the start rather than
// inheriting that wart.
type dsarAccount struct {
	ID              string `json:"id"`
	Email           string `json:"email"`
	DisplayName     string `json:"display_name,omitempty"`
	Role            string `json:"role"`
	MayViewEvidence bool   `json:"may_view_evidence"`
	Disabled        bool   `json:"disabled"`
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
func (s *Server) handleDSARExport(w http.ResponseWriter, r *http.Request) {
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

	rec, err := s.db.FindSubjectData(r.Context(), p.TenantID, identifier)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	var account *dsarAccount
	if rec.Account != nil {
		account = &dsarAccount{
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

	// Searching for a person is itself sensitive metadata worth recording
	// even when nothing matches -- an admin building a dossier on a
	// colleague is exactly the pattern this audit entry exists to surface.
	s.auditOn(r, p, "dsar.export", "subject", identifier, map[string]any{
		"account_found": account != nil,
		"events":        len(rec.Events), "incidents": len(rec.Incidents),
		"incident_notes": len(rec.IncidentNotes), "approval_requests": len(rec.ApprovalRequests),
		"audit_entries": len(rec.AuditEntries), "truncated": rec.Truncated,
	})

	writeJSON(w, r, http.StatusOK, map[string]any{
		"identifier": rec.Identifier, "generated_at": rec.GeneratedAt.Format(time.RFC3339Nano),
		"coverage_note": rec.CoverageNote, "account": account,
		"events": rec.Events, "incidents": rec.Incidents,
		"incident_notes": rec.IncidentNotes, "approval_requests": rec.ApprovalRequests,
		"audit_entries": auditRows, "truncated": rec.Truncated,
	})
}
