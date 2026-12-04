package api

import (
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/printjob"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

func (s *Server) handleSeenPrinters(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	rows, err := s.db.SeenPrinters(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	stamped, err := s.db.AnyPrintStamped(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	kept := printjob.Keep(rows)
	if kept == nil {
		kept = []printjob.Row{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"printers": kept, "stamped": stamped})
}
