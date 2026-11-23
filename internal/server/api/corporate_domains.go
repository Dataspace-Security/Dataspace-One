package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/rbac"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// The tenant's corporate email domains: what destination.account compares
// the account signed in to a site against. Compiled into every bundle, so a
// change reaches devices with the next publish.

func (s *Server) handleGetCorporateDomains(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	settings, err := s.db.AccountSettings(r.Context(), tenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, settings)
}

// handleSetCorporateDomains replaces the list. Gated like publishing a
// policy, and audited: it decides which accounts every account rule treats
// as the organisation's own.
func (s *Server) handleSetCorporateDomains(w http.ResponseWriter, r *http.Request) {
	p, ok := s.require(w, r, rbac.PolicyPublish)
	if !ok {
		return
	}
	var req struct {
		CorporateDomains []string `json:"corporate_domains"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed body")
		return
	}
	domains, err := normaliseCorporateDomains(req.CorporateDomains)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	before, err := s.db.AccountSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	by := p.UserID
	if err := s.db.SetCorporateDomains(r.Context(), p.TenantID, domains, &by, time.Now()); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditOn(r, p, "corporate_domains.update", "tenant", p.TenantID.String(), map[string]any{
		"from": before.CorporateDomains, "to": domains,
	})
	after, err := s.db.AccountSettings(r.Context(), p.TenantID)
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, after)
}

// normaliseCorporateDomains lower-cases, trims, de-duplicates and sorts the
// list, and refuses anything that is not a domain -- or is a consumer mail
// domain, which would make every account there "corporate".
func normaliseCorporateDomains(in []string) ([]string, error) {
	seen := map[string]bool{}
	out := []string{}
	for _, raw := range in {
		d, ok := policy.NormaliseDomainPattern(raw)
		if d == "" {
			continue
		}
		if !ok {
			return nil, fmt.Errorf("corporate_domains: %q is not a domain; write it as company.com or *.company.com", raw)
		}
		if policy.IsConsumerMailDomain(d) {
			return nil, fmt.Errorf("corporate_domains: %q is a personal mail domain; listing it would treat "+
				"every account there as your organisation's", d)
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	if len(out) > store.MaxCorporateDomains {
		return nil, fmt.Errorf("corporate_domains: at most %d domains", store.MaxCorporateDomains)
	}
	sort.Strings(out)
	return out, nil
}
