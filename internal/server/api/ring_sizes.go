package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Percentage rollout (0415):
//
//	GET /api/v1/rollout/ring-sizes   the tenant's cumulative ring percentages
//	PUT /api/v1/rollout/ring-sizes   set them; unpinned devices are re-derived at once (admin)

func (s *Server) handleGetRingSizes(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	sizes, err := s.db.RingSizesOf(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"sizes": sizes, "defaults": store.DefaultRingSizes})
}

func (s *Server) handlePutRingSizes(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var in store.RingSizes
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	before, _ := s.db.RingSizesOf(r.Context(), p.TenantID)
	moved, err := s.db.SetRingSizes(r.Context(), p.TenantID, in, p.Email, time.Now().UTC())
	if err != nil {
		if strings.Contains(err.Error(), "ring sizes must rise") {
			writeError(w, r, http.StatusBadRequest, "ring sizes must rise: canary at least 0.1%, then early, then broad, below 100%")
			return
		}
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "rollout.ring_sizes", "tenant", p.TenantID.String(), map[string]any{
		"from": before, "to": in, "devices_moved": moved,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"sizes": in, "devices_moved": moved})
}
