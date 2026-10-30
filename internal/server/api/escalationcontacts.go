package api

import (
	"encoding/json"
	"net/http"
	"net/mail"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// escalationContactsRequest is the settings body. A console form always
// submits its full list, not a delta -- the same shape
// privilegedUsersRequest already uses for the identical reason.
type escalationContactsRequest struct {
	Emails []string `json:"emails"`
}

type escalationContactsResponse struct {
	Emails []string `json:"emails"`
}

func escalationContactsJSON(emails []string) escalationContactsResponse {
	if emails == nil {
		emails = []string{}
	}
	return escalationContactsResponse{Emails: emails}
}

// handleGetEscalationContacts returns the tenant's configured notification
// list.
//
// Not admin-gated, the same reasoning handleGetPrivilegedUsers already
// gives: an analyst or auditor asking who gets copied on an escalation
// needs to see this, not just whoever can change it.
func (s *Server) handleGetEscalationContacts(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	emails, err := s.db.EscalationContacts(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, escalationContactsJSON(emails))
}

// handleSetEscalationContacts replaces the tenant's list.
//
// Admin-only and audited. This is a tenant-wide setting that decides who
// receives a notice about every future escalation, not a per-analyst
// preference -- the same reasoning handleSetPrivilegedUsers already gives.
//
// The shape checks below duplicate what SetEscalationContacts itself
// enforces, deliberately: this handler's copy exists so a caller who got
// the input wrong sees 400, not 500.
func (s *Server) handleSetEscalationContacts(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	var req escalationContactsRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if len(req.Emails) > 50 {
		writeError(w, r, http.StatusBadRequest, "at most 50 escalation contacts")
		return
	}
	for _, e := range req.Emails {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		if _, err := mail.ParseAddress(e); err != nil {
			writeError(w, r, http.StatusBadRequest, "invalid escalation contact email: "+e)
			return
		}
	}

	before, err := s.db.EscalationContacts(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	if err := s.db.SetEscalationContacts(r.Context(), p.TenantID, req.Emails); err != nil {
		s.fail(w, r, err)
		return
	}

	after, err := s.db.EscalationContacts(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "escalation_contacts.configure", "tenant", p.TenantID.String(), map[string]any{
		"before": before,
		"after":  after,
	})

	writeJSON(w, r, http.StatusOK, escalationContactsJSON(after))
}
