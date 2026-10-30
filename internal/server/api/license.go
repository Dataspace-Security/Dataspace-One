package api

import (
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// handleGetLicense reports the deployment's entitlement.
//
// Readable by every authenticated role, auditors included. It is a fact about
// the installation, not about a tenant's data: seats bought, seats used, when it
// expires, and this installation's id -- which the operator needs in order to be
// issued a bound licence in the first place.
//
// Not admin-only, because the person who notices "we are at 498 of 500 seats"
// should not have to be the person who can change the tenant's identity
// provider. The numbers disclose nothing an analyst cannot already count off the
// Devices page.
//
// On a deployment with no licence -- the multi-tenant service, and every
// development build -- it answers {"licensed": false} rather than 404. The
// console has to render something either way, and "there is no licence here" is
// a different answer from "this server has no such endpoint".
func (s *Server) handleGetLicense(w http.ResponseWriter, r *http.Request) {
	if _, err := tenancy.TenantID(r.Context()); err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	state, err := s.licensing.State(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, state)
}
