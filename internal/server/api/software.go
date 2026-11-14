package api

import (
	"net/http"
	"strconv"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// handleListSoftware is the first slice of fleet visibility: what is
// installed, and on which devices.
//
// The events and findings pages already answer "where is data going" and
// "where does it sit" -- this answers a third, more basic fleet question
// this product could not answer at all before: what does a device actually
// have on it.
func (s *Server) handleListSoftware(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	filter := store.SoftwareFilter{
		Name: r.URL.Query().Get("name"),
	}
	if n, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil {
		filter.Limit = n
	}
	if raw := r.URL.Query().Get("device_id"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "malformed device id")
			return
		}
		filter.DeviceID = &id
	}

	found, err := s.db.ListSoftware(r.Context(), tenantID, filter)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if found == nil {
		found = []store.Software{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"software": found})
}
