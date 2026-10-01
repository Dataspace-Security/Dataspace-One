package api

import (
	"encoding/json"
	"net/http"

	"github.com/dataspace-security/dlp/internal/server/tenancy"
)

// requireAdmin resolves the principal and enforces an administrative role,
// writing the response itself when it refuses.
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return tenancy.Principal{}, false
	}
	if !p.IsAdmin() {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return tenancy.Principal{}, false
	}
	return p, true
}

// requireRole resolves the principal and allows only the named roles,
// writing the response itself when it refuses. The general form of
// requireAdmin and requireAuditor, for the handlers whose rule is a list
// rather than "administrative": a single role gets a message that names
// it, since "insufficient permissions" tells an admin nothing about why
// the owner's button is not theirs.
func (s *Server) requireRole(w http.ResponseWriter, r *http.Request, roles ...string) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return tenancy.Principal{}, false
	}
	for _, role := range roles {
		if p.Role == role {
			return p, true
		}
	}
	msg := "insufficient permissions"
	if len(roles) == 1 && roles[0] == "owner" {
		msg = "only the workspace owner can do this"
	}
	writeError(w, r, http.StatusForbidden, msg)
	return tenancy.Principal{}, false
}

// decodeJSON reads a bounded JSON body.
func decodeJSON(w http.ResponseWriter, r *http.Request, into any) error {
	return json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(into)
}

// requireAuditor resolves the principal and allows an administrator or the
// auditor role, writing the response itself when it refuses.
//
// The audit log and the Compliance Center share this: reading them is the
// auditor role's entire purpose. An analyst is deliberately outside it. The log
// records who viewed match evidence and who was refused it, which is a record
// of what colleagues looked at -- reading that is a governance function, not
// part of triaging an incident.
func (s *Server) requireAuditor(w http.ResponseWriter, r *http.Request) (tenancy.Principal, bool) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "not signed in")
		return tenancy.Principal{}, false
	}
	if !p.IsAdmin() && p.Role != "auditor" {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return tenancy.Principal{}, false
	}
	return p, true
}
