package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/aigov"
	"github.com/dataspace-security/dssone/internal/server/aitier"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

func (s *Server) handleGetAIHostTiers(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	rows, err := s.db.AIHostTiers(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.AIHostTier{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"hosts": rows})
}

func (s *Server) handlePutAIHostTiers(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "aitier.put", nil, nil, "label AI hosts enterprise or consumer") {
		return
	}
	var in struct {
		Hosts []store.AIHostTier `json:"hosts"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if len(in.Hosts) > 40 {
		writeError(w, r, http.StatusBadRequest, "at most 40 hosts")
		return
	}
	seen := map[string]bool{}
	rows := make([]store.AIHostTier, 0, len(in.Hosts))
	for _, row := range in.Hosts {
		host, err := aitier.Host(row.Host)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		tier, err := aitier.Tier(row.Tier)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, err.Error())
			return
		}
		if seen[host] {
			writeError(w, r, http.StatusBadRequest, "host listed twice: "+host)
			return
		}
		seen[host] = true
		rows = append(rows, store.AIHostTier{Host: host, Tier: tier})
	}
	if err := s.db.ReplaceAIHostTiers(r.Context(), p.TenantID, rows); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "aitier.put", "aitier", p.TenantID.String(), map[string]any{"count": len(rows)})
	writeJSON(w, r, http.StatusOK, map[string]any{"hosts": rows})
}

func (s *Server) handleReadAIHostTiers(w http.ResponseWriter, r *http.Request) {
	p, ok := s.adminOr403(w, r)
	if !ok {
		return
	}
	// N4: URL import replaces the whole list — same change-approval gate as PUT.
	if s.p8GateReplay(w, r, p, store.ChangeActionIntegrationChange, "aitier.read", nil, nil, "replace AI host tiers from a URL") {
		return
	}
	var in struct {
		BaseURL string `json:"base_url"`
		Token   string `json:"token"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	rawURL, err := aitier.ReadURL(in.BaseURL)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	body, err := (&aitier.Client{Reach: s.siemReach}).Get(r.Context(), rawURL, strings.TrimSpace(in.Token))
	if err != nil {
		writeError(w, r, http.StatusBadGateway, "the read failed")
		return
	}
	rows, err := aitier.ParseTiers(body)
	if err != nil {
		writeError(w, r, http.StatusBadGateway, err.Error())
		return
	}
	if err := s.db.ReplaceAIHostTiers(r.Context(), p.TenantID, rows); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "aitier.read", "aitier", p.TenantID.String(), map[string]any{"count": len(rows)})
	writeJSON(w, r, http.StatusOK, map[string]any{"read": len(rows), "hosts": rows})
}

func (s *Server) handleSeenAIHosts(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	rows, err := s.db.SeenAIHosts(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	if rows == nil {
		rows = []store.SeenAIHost{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"hosts": rows})
}

func (s *Server) handleAIGovernance(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	seen, err := s.db.SeenAIHosts(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	tiers, err := s.db.AIHostTiers(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	rows := aigov.Join(seen, tiers)
	if rows == nil {
		rows = []aigov.Row{}
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"hosts": rows})
}
