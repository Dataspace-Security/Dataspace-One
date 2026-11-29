package api

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/licensing"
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
	writeJSON(w, r, http.StatusOK, licenseReply{State: state, Environment: s.environment})
}

// licenseReply is the licence plus the other fact about the installation the
// console's top bar shows: the environment the operator named with
// -environment. Omitted when they named none, so the console shows no chip
// rather than a guess.
type licenseReply struct {
	licensing.State
	Environment string `json:"environment,omitempty"`
}

// Environments are the values -environment accepts. A short fixed list, so
// the console can name each one in plain words and a typo fails at start-up
// instead of showing on every page.
var Environments = []string{"production", "staging", "development", "local", "test"}

// ValidEnvironment refuses an -environment the console could not name.
// Empty is valid: it means the operator did not say, and no chip shows.
func ValidEnvironment(v string) error {
	if v == "" || slices.Contains(Environments, v) {
		return nil
	}
	return fmt.Errorf("-environment %q must be one of %s, or empty", v, strings.Join(Environments, ", "))
}
