package api

import (
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/dataspace-security/dssone/internal/server/threatmodel"
)

// handleThreatModel: GET /api/v1/security/threat-model. The platform's threat
// model (docs/THREAT_MODEL.md, built into the server), read-only, for the
// people who review security: owners, administrators and auditors, as for
// Security controls. It describes the product, not the workspace, so it
// holds no tenant data; it is not public because its residual-risk column is
// a map of where to push.
func (s *Server) handleThreatModel(w http.ResponseWriter, r *http.Request) {
	p, err := tenancy.FromContext(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !p.IsAdmin() && p.Role != "auditor" {
		writeError(w, r, http.StatusForbidden, "insufficient permissions")
		return
	}
	writeJSON(w, r, http.StatusOK, threatModelDoc)
}

// threatModelDoc is parsed once: the document cannot change without a new
// build. It is the customer view (threatmodel.ForCustomers): the engineering
// citations -- source files, functions, tables, migration and PRD numbers --
// are taken out.
var threatModelDoc = threatmodel.ForCustomers(threatmodel.Current(), store.SchemaNames())
