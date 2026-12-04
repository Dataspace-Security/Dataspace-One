package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/mcpname"
	"github.com/dataspace-security/dssone/internal/server/store"
)

func (s *Server) handleGetMCPProcesses(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	names, err := s.db.MCPProcesses(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if names == nil {
		names = []string{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"names": names})
}

func (s *Server) handlePutMCPProcesses(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "mcp.put", nil, nil, "list MCP server process names") {
		return
	}
	var in struct {
		Names []string `json:"names"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if len(in.Names) > 40 {
		writeError(w, r, http.StatusBadRequest, "at most 40 process names")
		return
	}
	seen := map[string]bool{}
	names := make([]string, 0, len(in.Names))
	for _, raw := range in.Names {
		name, err := mcpname.Name(raw)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		key := strings.ToLower(name)
		if seen[key] {
			writeError(w, r, http.StatusBadRequest, "process listed twice: "+name)
			return
		}
		seen[key] = true
		names = append(names, name)
	}
	if err := s.db.ReplaceMCPProcesses(r.Context(), p.TenantID, names); err != nil {
		s.fail(w, r, err)
		return
	}
	published := s.republishAgentBundle(r.Context(), p.TenantID, p.UserID)
	s.auditOn(r, p, "mcp.put", "mcp", p.TenantID.String(), map[string]any{
		"count": len(names), "bundle_published": published,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"names": names, "bundle_published": published})
}
