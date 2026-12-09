package api

import (
	"net/http"
	"strconv"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// handleInventory is the data map: what sensitive data exists, and where.
//
// The collectors answer "where is it going"; this answers "where is it". Both
// halves are what a customer means by "show me our data", and until discovery
// existed the product could only answer one of them.
func (s *Server) handleInventory(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	rows, err := s.db.Inventory(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.InventoryRow{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"inventory": rows})
}

// handleListFindings returns the files behind the map.
func (s *Server) handleListFindings(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}

	filter := store.FindingFilter{
		Label:   r.URL.Query().Get("label"),
		Dataset: r.URL.Query().Get("dataset"),
		// endpoint (agents' scans) or connector (cloud and database
		// connectors); empty is both.
		Source: r.URL.Query().Get("source"),
	}
	if filter.Source != "" && filter.Source != "endpoint" && filter.Source != "connector" {
		writeError(w, r, http.StatusBadRequest, "source must be endpoint or connector")
		return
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

	found, err := s.db.ListFindings(r.Context(), tenantID, filter)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if found == nil {
		found = []store.Finding{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"findings": found})
}
