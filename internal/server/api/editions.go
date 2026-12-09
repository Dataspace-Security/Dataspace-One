package api

import (
	"net/http"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/flags"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
)

// Editions (PRD 47): the DLP, Patch & Vulnerability and Unified SKUs with
// their per-endpoint prices, for the billing page and the platform pricing
// tab. Unified is dark-launched behind flags.UnifiedEdition: a workspace the
// operator has not turned it on for does not see it.

func (s *Server) editionRoutes() {
	s.mux.Handle("GET /api/v1/billing/editions", s.authenticated(s.handleListEditions))
	s.mux.HandleFunc("GET /api/v1/platform/editions", s.handlePlatformListEditions)
}

type editionRow struct {
	billing.EditionInfo
	// Features is every feature the edition includes, cross-module ones last.
	Features []billing.Feature `json:"features"`
}

func editionRows(includeUnified bool) []editionRow {
	out := []editionRow{}
	for _, e := range billing.Editions() {
		if e.SKU == billing.EditionUnified && !includeUnified {
			continue
		}
		out = append(out, editionRow{EditionInfo: e, Features: billing.EditionFeatures(e.SKU)})
	}
	return out
}

func (s *Server) handleListEditions(w http.ResponseWriter, r *http.Request) {
	tenantID, err := tenancy.TenantID(r.Context())
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid credentials")
		return
	}
	unified := s.flags.Enabled(r.Context(), tenantID, flags.UnifiedEdition)
	writeJSON(w, r, http.StatusOK, map[string]any{
		"editions":          editionRows(unified),
		"unified_available": unified,
		"currency":          "INR",
		"unit":              "per endpoint per month",
	})
}

// handlePlatformListEditions: GET /api/v1/platform/editions. Every edition,
// Unified included, with the vulnerability product's feature prices -- the
// operator's pricing tab.
func (s *Server) handlePlatformListEditions(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	products := []map[string]any{}
	for _, p := range billing.Products() {
		paid := []map[string]any{}
		for _, f := range billing.PaidFeatures(p) {
			paid = append(paid, map[string]any{"feature": f, "placeholder_paise": billing.PlaceholderPaise(f)})
		}
		products = append(products, map[string]any{"product": p, "defaults": billing.DefaultFeatures(p), "paid": paid})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{
		"editions": editionRows(true), "products": products, "currency": "INR", "unit": "per endpoint per month",
	})
}
