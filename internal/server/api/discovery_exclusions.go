package api

import (
	"net/http"

	"github.com/dataspace-security/dssone/internal/protocol"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

type discoveryExclusionsBody struct {
	Patterns []string `json:"patterns"`
}

// handleDiscoveryExclusions returns the directories the scan skips.
func (s *Server) handleDiscoveryExclusions(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	patterns, err := s.db.DiscoveryExclusions(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, discoveryExclusionsBody{Patterns: patterns})
}

// handlePutDiscoveryExclusions replaces the skip list. It takes effect on
// the next policy publish, which is what carries the list to the agent.
func (s *Server) handlePutDiscoveryExclusions(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	var req discoveryExclusionsBody
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if len(req.Patterns) > protocol.MaxDiscoveryExclusions {
		writeError(w, r, http.StatusBadRequest, "at most 40 directories")
		return
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(req.Patterns))
	for _, raw := range req.Patterns {
		clean, ok := protocol.DiscoveryExclusionOK(raw)
		if !ok {
			writeError(w, r, http.StatusBadRequest, "a directory name or a path is required, and it cannot skip the whole disk")
			return
		}
		if seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	if err := s.db.PutDiscoveryExclusions(r.Context(), p.TenantID, out); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "discovery.exclusions", "discovery", "exclusions", map[string]any{"patterns": out})
	writeJSON(w, r, http.StatusOK, discoveryExclusionsBody{Patterns: out})
}
