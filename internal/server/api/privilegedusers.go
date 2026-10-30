package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// privilegedUsersRequest is the settings body. A console form always submits
// its full list, not a delta, so unlike workingHoursRequest's pointer
// fields, this is not a partial-update shape.
type privilegedUsersRequest struct {
	Identifiers []string `json:"identifiers"`
}

type privilegedUsersResponse struct {
	Identifiers []string `json:"identifiers"`
}

func privilegedUsersJSON(identifiers []string) privilegedUsersResponse {
	if identifiers == nil {
		identifiers = []string{}
	}
	return privilegedUsersResponse{Identifiers: identifiers}
}

// handleGetPrivilegedUsers returns the tenant's configured list.
//
// Not admin-gated, the same reasoning handleGetWorkingHours already gives:
// this is what risk.Input.PrivilegedUser is evaluated against, so an
// analyst triaging a queue or an auditor asking why a score reads the way
// it does both need to see it, not just whoever can change it.
func (s *Server) handleGetPrivilegedUsers(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	identifiers, err := s.db.PrivilegedUsers(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, privilegedUsersJSON(identifiers))
}

// handleSetPrivilegedUsers replaces the tenant's list.
//
// Admin-only and audited. This is a tenant-wide setting that changes how
// every future event is scored, not a per-analyst preference -- the same
// reasoning handleSetWorkingHours already gives.
//
// The shape checks below duplicate what SetPrivilegedUsers itself enforces,
// deliberately: this handler's copy exists so a caller who got the input
// wrong sees 400, not 500.
func (s *Server) handleSetPrivilegedUsers(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}

	var req privilegedUsersRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	if len(req.Identifiers) > 500 {
		writeError(w, r, http.StatusBadRequest, "at most 500 identifiers")
		return
	}
	for _, id := range req.Identifiers {
		if strings.TrimSpace(id) == "" {
			writeError(w, r, http.StatusBadRequest, "identifier cannot be empty")
			return
		}
		if len(id) > 320 {
			writeError(w, r, http.StatusBadRequest, "identifier exceeds 320 characters")
			return
		}
	}

	before, err := s.db.PrivilegedUsers(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	if err := s.db.SetPrivilegedUsers(r.Context(), p.TenantID, req.Identifiers); err != nil {
		s.fail(w, r, err)
		return
	}

	after, err := s.db.PrivilegedUsers(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}

	s.auditOn(r, p, "privileged_users.configure", "tenant", p.TenantID.String(), map[string]any{
		"before": before,
		"after":  after,
	})

	writeJSON(w, r, http.StatusOK, privilegedUsersJSON(after))
}
