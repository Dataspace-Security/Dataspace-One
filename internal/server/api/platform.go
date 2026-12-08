package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// The superadmin plane: the HTTP surface that turns the thin
// -platform-admin-token seam into full control over feature access, pricing,
// tenant lifecycle and a global kill switch, for both products, in SaaS and
// on-prem.
//
// Every handler here calls s.platformAuthorized(w, r) first -- the same guard
// the account suspend/unsuspend operations use (account.go) -- and on success
// records the act on the deployment-wide platform_audit chain via
// s.auditPlatformAct. There is no tenant session and no console role: a
// superadmin act is a platform act, reached by the shared token, and audited
// separately from any tenant's own evidence chain (separation of duty).
//
// # SaaS vs on-prem
//
// In SaaS the authority is live: the feature_prices catalogue a superadmin
// edits and the tenant_entitlements a superadmin grants. On-prem the authority
// is the signed dslic2 licence (s.licenceGoverned): the catalogue is not
// editable and entitlements are fixed by the grant, so the WRITE handlers
// refuse with 409 "governed by licence". Reads still work on both -- an
// on-prem operator can see the licence-derived catalogue and entitlements.

// auditPlatformAct records one superadmin act on the platform chain. A failure
// to write the audit row is logged but does not fail the act: the same choice
// auditAsPlatform makes for the tenant chain, for the same reason -- losing the
// evidence row must not undo a platform decision that already took effect.
func (s *Server) auditPlatformAct(r *http.Request, action, targetType, targetID string, targetTenant *uuid.UUID, detail map[string]any) {
	body := []byte("{}")
	if detail != nil {
		if marshalled, err := json.Marshal(detail); err == nil {
			body = marshalled
		}
	}
	if _, err := s.db.AppendPlatformAudit(r.Context(), store.PlatformAuditEntry{
		Actor: platformActor(r), Action: action, TargetType: targetType, TargetID: targetID,
		TargetTenant: targetTenant, Detail: body,
	}); err != nil {
		s.log.Warn("could not write platform audit entry", "action", action, "err", err)
	}
}

// licenceRefusesWrite answers the on-prem write with 409 and reports true when
// the deployment is governed by a licence. The handler returns immediately on
// true. On-prem the signed dslic2 licence is the authority on entitlement and
// prices; a live write would be a second, divergent source of truth.
func (s *Server) licenceRefusesWrite(w http.ResponseWriter, r *http.Request) bool {
	if s.licenceGoverned {
		writeError(w, r, http.StatusConflict,
			"entitlement and prices are governed by the signed licence on this deployment")
		return true
	}
	return false
}

// --- Feature/price catalogue (SaaS) ---------------------------------------

type featurePriceBody struct {
	Product    string `json:"product"`
	Feature    string `json:"feature"`
	PricePaise int64  `json:"price_paise"`
	IsDefault  bool   `json:"is_default"`
}

// handlePlatformListFeatures: GET /api/v1/platform/features. Reads the whole
// catalogue. On-prem the authority is the signed dslic2 grant, so the read is
// synthesised from the grant (features it pays for plus the product's free
// defaults, priced from the grant or the placeholder) rather than the DB
// feature_prices table, which is empty on a fresh on-prem install. SaaS reads
// the live feature_prices table. Reads are allowed on both.
func (s *Server) handlePlatformListFeatures(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	if s.licenceGoverned {
		writeJSON(w, r, http.StatusOK, map[string]any{
			"features": licenceCatalogue(s.licenceGrant),
			"source":   "licence",
		})
		return
	}
	rows, err := s.db.ListFeaturePrices(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"features": rows, "source": "catalogue"})
}

// handlePlatformPutFeature: PUT /api/v1/platform/features/{product}/{feature}.
// Upserts one catalogue row -- define a product/feature, mark it default vs
// paid, set its per-endpoint price. Refused on-prem.
func (s *Server) handlePlatformPutFeature(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	if s.licenceRefusesWrite(w, r) {
		return
	}
	product := strings.TrimSpace(r.PathValue("product"))
	feature := strings.TrimSpace(r.PathValue("feature"))
	if !validProduct(product) {
		writeError(w, r, http.StatusBadRequest, "product must be dlp or patcher")
		return
	}
	if feature == "" {
		writeError(w, r, http.StatusBadRequest, "feature is required")
		return
	}
	var body featurePriceBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	if body.PricePaise < 0 {
		writeError(w, r, http.StatusBadRequest, "price_paise must not be negative")
		return
	}
	fp := store.FeaturePrice{
		Product: product, Feature: feature,
		PricePaise: body.PricePaise, IsDefault: body.IsDefault,
	}
	if err := s.db.UpsertFeaturePrice(r.Context(), fp); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditPlatformAct(r, "platform.feature.upsert", "feature", product+"/"+feature, nil, map[string]any{
		"product": product, "feature": feature,
		"price_paise": body.PricePaise, "is_default": body.IsDefault,
	})
	writeJSON(w, r, http.StatusOK, fp)
}

// handlePlatformDeleteFeature: DELETE /api/v1/platform/features/{product}/{feature}.
// Removes a feature from the catalogue. Refused on-prem.
func (s *Server) handlePlatformDeleteFeature(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	if s.licenceRefusesWrite(w, r) {
		return
	}
	product := strings.TrimSpace(r.PathValue("product"))
	feature := strings.TrimSpace(r.PathValue("feature"))
	if !validProduct(product) || feature == "" {
		writeError(w, r, http.StatusBadRequest, "product and feature are required")
		return
	}
	if err := s.db.DeleteFeaturePrice(r.Context(), product, feature); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditPlatformAct(r, "platform.feature.delete", "feature", product+"/"+feature, nil, map[string]any{
		"product": product, "feature": feature,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"deleted": true})
}

// --- Entitlement grant / revoke / seats -----------------------------------

type entitlementBody struct {
	Tenant  string `json:"tenant"` // slug
	Product string `json:"product"`
	Feature string `json:"feature"`
	Seats   int    `json:"seats"`
}

// handlePlatformGrantEntitlement: POST /api/v1/platform/entitlements/grant
// {tenant, product, feature}. Adds a paid feature to the tenant's entitlement
// for a product. Refused on-prem (the grant is the authority there).
func (s *Server) handlePlatformGrantEntitlement(w http.ResponseWriter, r *http.Request) {
	s.entitlementOp(w, r, "grant")
}

// handlePlatformRevokeEntitlement: POST /api/v1/platform/entitlements/revoke
// {tenant, product, feature}. Removes a paid feature. Refused on-prem.
func (s *Server) handlePlatformRevokeEntitlement(w http.ResponseWriter, r *http.Request) {
	s.entitlementOp(w, r, "revoke")
}

// entitlementOp is the shared grant/revoke path: authorise, refuse on-prem,
// resolve the tenant by slug, read the current entitlement, add or drop the
// feature, write it back, audit. The feature must be a real paid feature of
// the named product -- a default is never granted (it is always on) and an
// unknown feature is rejected rather than silently stored.
//
// This is a SaaS-only WRITE: it is 409'd on-prem by licenceRefusesWrite, where
// the signed licence grant is the authority. The on-prem READ authority is the
// entitlement resolver (entsource.go), which reads the grant, not this table.
func (s *Server) entitlementOp(w http.ResponseWriter, r *http.Request, op string) {
	if !s.platformAuthorized(w, r) {
		return
	}
	if s.licenceRefusesWrite(w, r) {
		return
	}
	var body entitlementBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	slug := strings.TrimSpace(body.Tenant)
	product := strings.TrimSpace(body.Product)
	feature := strings.TrimSpace(body.Feature)
	if slug == "" || !validProduct(product) || feature == "" {
		writeError(w, r, http.StatusBadRequest, "tenant, product and feature are required")
		return
	}
	if billing.FeatureProduct(billing.Feature(feature)) != billing.Product(product) || !billing.IsPaid(billing.Feature(feature)) {
		writeError(w, r, http.StatusBadRequest, "not a paid feature of that product")
		return
	}

	tenantID, err := s.db.TenantIDBySlug(r.Context(), slug)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "no such tenant")
			return
		}
		s.fail(w, r, err)
		return
	}

	ent, err := s.db.TenantEntitlement(r.Context(), tenantID, product)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		s.fail(w, r, err)
		return
	}
	if errors.Is(err, pgx.ErrNoRows) {
		// No row yet: start from an empty entitlement for this product.
		ent = store.Entitlement{TenantID: tenantID, Product: product}
	}

	ent.AllowedFeatures = applyFeature(ent.AllowedFeatures, feature, op == "grant")
	if err := s.db.SetTenantEntitlement(r.Context(), tenantID, ent); err != nil {
		s.fail(w, r, err)
		return
	}
	s.forgetAccountState(tenantID)
	s.auditPlatformAct(r, "platform.entitlement."+op, "entitlement", product+"/"+feature, &tenantID, map[string]any{
		"tenant": slug, "product": product, "feature": feature,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{
		"tenant": slug, "product": product, "allowed_features": ent.AllowedFeatures,
	})
}

// applyFeature adds or removes a feature from the allowed set, preserving order
// and never duplicating. Returns a non-nil slice so an empty set writes as "{}".
func applyFeature(allowed []string, feature string, add bool) []string {
	out := make([]string, 0, len(allowed)+1)
	found := false
	for _, f := range allowed {
		if f == feature {
			found = true
			if !add {
				continue // drop it
			}
		}
		out = append(out, f)
	}
	if add && !found {
		out = append(out, feature)
	}
	return out
}

// handlePlatformSetSeats: PUT /api/v1/platform/entitlements/seats
// {tenant, product, seats}. Sets the per-product endpoint seat ceiling.
// Refused on-prem (the ceiling is Grant.Seats there).
//
// Like entitlementOp this is a SaaS-only WRITE, 409'd on-prem by
// licenceRefusesWrite; the on-prem READ authority is the entitlement resolver
// (entsource.go), which reads the grant rather than this table.
func (s *Server) handlePlatformSetSeats(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	if s.licenceRefusesWrite(w, r) {
		return
	}
	var body entitlementBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	slug := strings.TrimSpace(body.Tenant)
	product := strings.TrimSpace(body.Product)
	if slug == "" || !validProduct(product) {
		writeError(w, r, http.StatusBadRequest, "tenant and product are required")
		return
	}
	if body.Seats < 0 {
		writeError(w, r, http.StatusBadRequest, "seats must not be negative")
		return
	}

	tenantID, err := s.db.TenantIDBySlug(r.Context(), slug)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "no such tenant")
			return
		}
		s.fail(w, r, err)
		return
	}
	ent, err := s.db.TenantEntitlement(r.Context(), tenantID, product)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		s.fail(w, r, err)
		return
	}
	if errors.Is(err, pgx.ErrNoRows) {
		ent = store.Entitlement{TenantID: tenantID, Product: product}
	}
	ent.Seats = body.Seats
	if err := s.db.SetTenantEntitlement(r.Context(), tenantID, ent); err != nil {
		s.fail(w, r, err)
		return
	}
	s.forgetAccountState(tenantID)
	s.auditPlatformAct(r, "platform.entitlement.seats", "entitlement", product, &tenantID, map[string]any{
		"tenant": slug, "product": product, "seats": body.Seats,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"tenant": slug, "product": product, "seats": body.Seats})
}

// --- Tenant lifecycle: create ---------------------------------------------

type createTenantBody struct {
	Slug    string `json:"slug"`
	Name    string `json:"name"`
	Edition string `json:"edition,omitempty"`
}

// handlePlatformCreateTenant: POST /api/v1/platform/tenants {slug, name,
// edition}. Provisions a tenant as a platform act. The existing suspend/
// unsuspend/payment routes stay where they are (account.go); this adds the
// create side of tenant lifecycle to the superadmin surface.
func (s *Server) handlePlatformCreateTenant(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	var body createTenantBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	slug := strings.TrimSpace(body.Slug)
	name := strings.TrimSpace(body.Name)
	if slug == "" || name == "" {
		writeError(w, r, http.StatusBadRequest, "slug and name are required")
		return
	}
	t, err := s.db.CreateTenant(r.Context(), slug, name, strings.TrimSpace(body.Edition))
	if errors.Is(err, store.ErrSlugTaken) {
		writeError(w, r, http.StatusConflict, "a tenant with that slug already exists")
		return
	}
	if err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditPlatformAct(r, "platform.tenant.create", "tenant", t.ID.String(), &t.ID, map[string]any{
		"slug": t.Slug, "name": t.Name, "edition": t.Edition,
	})
	writeJSON(w, r, http.StatusCreated, map[string]any{
		"id": t.ID.String(), "slug": t.Slug, "name": t.Name, "edition": t.Edition,
	})
}

// --- Tenant data residency (0088) -----------------------------------------

// residencyBody is the shape both residency handlers take: one tenant, one
// region. The region is the only free-text field, and it is validated against
// the same closed pattern the store writes with -- a label that does not
// parse is a 400 here rather than a stored pin no router can serve.
type residencyBody struct {
	Tenant string `json:"tenant"` // slug
	Region string `json:"region"` // "" clears the pin
}

// handlePlatformListResidency: GET /api/v1/platform/residency. The operator's
// read side of the control: every tenant, its region, and its pin. The pin is
// the one knob that changes where a tenant's objects live, and an operator
// settling or auditing a residency contract asks "which tenants are pinned,
// and where" -- that is this list.
func (s *Server) handlePlatformListResidency(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	rows, err := s.db.ListTenantResidency(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	// A snake_case view rather than the store struct shipped raw: store
	// structs carry no json tags, and this codebase's own userRow comment
	// (users.go) is the reason that is a defect, not a style point.
	tenants := make([]map[string]any, 0, len(rows))
	for _, t := range rows {
		tenants = append(tenants, map[string]any{
			"id": t.TenantID, "slug": t.Slug,
			"region": t.Region, "data_residency": t.DataResidency,
		})
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"tenants": tenants})
}

// handlePlatformSetResidency: PUT /api/v1/platform/residency {tenant, region}.
// Sets (or, with an empty region, clears) one tenant's data-residency pin. A
// platform act, for the reason the suspension and dunning operations above
// give: the pin is a contract the operator writes, not a tenant's own
// setting, so it is reached by the shared token and recorded on the
// platform_audit chain, off any tenant's own evidence chain.
func (s *Server) handlePlatformSetResidency(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	var body residencyBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	slug := strings.TrimSpace(body.Tenant)
	region := strings.TrimSpace(body.Region)
	if slug == "" {
		writeError(w, r, http.StatusBadRequest, "tenant is required")
		return
	}
	// A label the storage router could never serve is a 400, not a stored pin
	// that every later write trips over: the closed pattern (the sign-up form's
	// own region vocabulary plus a deployment's additions) is checked before
	// the write, the way the store checks it on its side.
	if region != "" && !store.DataResidencyRegionPattern.MatchString(region) {
		writeError(w, r, http.StatusBadRequest, "region is not a region label")
		return
	}

	tenantID, err := s.db.TenantIDBySlug(r.Context(), slug)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "no such tenant")
			return
		}
		s.fail(w, r, err)
		return
	}
	if err := s.db.SetTenantDataResidency(r.Context(), tenantID, region); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditPlatformAct(r, "platform.residency.set", "tenant", tenantID.String(), &tenantID, map[string]any{
		"tenant": slug, "region": region,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"tenant": slug, "data_residency": region})
}

// handlePlatformCost: GET /api/v1/platform/cost. The operator's spend
// snapshot: the live paid-plan workspaces with their MRR contribution and
// dunning state, the invoice ledger by status (collected versus owed), and
// the dunning distribution across tenants. A read -- it audits nothing, the
// way the other GETs on this plane do; the acts that change what it reports
// (suspension, dunning writes, plan changes) are the ones that carry
// platform_audit rows.
//
// The MRR is what the catalogue prices it at: billing.MonthlyTotal per
// tenant, which for a yearly cycle is the month the paid-up year costs
// (the board's "Rs 92 / device / mo, billed yearly"), not the whole year.
// Enterprise workspaces have no list price -- MonthlyTotal refuses them with
// ErrCustomPlan for exactly that reason -- so they are counted, not summed:
// their number is the honest answer to "how much of the revenue is off
// this ledger". A workspace with a negotiated per-device price (0089) is
// summed at that price, Enterprise included.
func (s *Server) handlePlatformCost(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	report, err := s.db.CostReport(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}

	mrrPaise := int64(0)
	unpricedTenants := 0
	for _, t := range report.Tenants {
		sheet, err := billing.ParseCustomPrices(t.CustomPrices)
		if err != nil {
			s.fail(w, r, err)
			return
		}
		monthly, err := billing.MonthlyTotalWith(t.Plan, t.Cycle, t.SeatLimit, sheet)
		if err != nil {
			if errors.Is(err, billing.ErrCustomPlan) {
				unpricedTenants++
				continue
			}
			// An unknown plan is a catalogue that moved out from under
			// the rows: report the tenant and refuse the total rather
			// than silently dropping its seats from the number.
			s.fail(w, r, err)
			return
		}
		mrrPaise += monthly
	}

	// A snake_case view rather than the store structs shipped raw: store
	// structs carry no json tags (the userRow comment in users.go is the
	// codebase-wide reason that is a defect, not a style point).
	tenants := make([]map[string]any, 0, len(report.Tenants))
	invoices := make([]map[string]any, 0, len(report.Invoices))
	dunning := map[string]int{}
	for _, t := range report.Tenants {
		dunning[t.DunningState]++
		tenants = append(tenants, map[string]any{
			"id": t.TenantID, "plan": t.Plan, "cycle": t.Cycle,
			"seat_limit": t.SeatLimit, "dunning_state": t.DunningState,
			"data_residency": t.Residency,
		})
	}
	for _, a := range report.Invoices {
		invoices = append(invoices, map[string]any{
			"status": a.Status, "count": a.Count, "amount_paise": a.AmountPaise,
		})
	}

	writeJSON(w, r, http.StatusOK, map[string]any{
		"tenants":          tenants,
		"mrr_paise":        mrrPaise,
		"unpriced_tenants": unpricedTenants,
		"invoices":         invoices,
		"dunning":          dunning,
	})
}

// --- Global kill switch ----------------------------------------------------

type killSwitchBody struct {
	Product string `json:"product"`
	Feature string `json:"feature"`
	Reason  string `json:"reason,omitempty"`
}

// handlePlatformListKillSwitches: GET /api/v1/platform/kill-switch.
func (s *Server) handlePlatformListKillSwitches(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	rows, err := s.db.ListKillSwitches(r.Context())
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"kill_switches": rows})
}

// handlePlatformSetKillSwitch: POST /api/v1/platform/kill-switch
// {product, feature, reason}. Force-disables a feature (or, with feature '*',
// a whole product) across every tenant. Allowed on-prem too: a kill switch is
// an operational override, not a commercial fact, and an on-prem operator must
// be able to take a feature down regardless of what the licence grants.
func (s *Server) handlePlatformSetKillSwitch(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	var body killSwitchBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	product := strings.TrimSpace(body.Product)
	feature := strings.TrimSpace(body.Feature)
	if !validProduct(product) || feature == "" {
		writeError(w, r, http.StatusBadRequest, "product (dlp|patcher) and feature ('*' for all) are required")
		return
	}
	if err := s.db.SetKillSwitch(r.Context(), product, feature, strings.TrimSpace(body.Reason)); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditPlatformAct(r, "platform.kill_switch.set", "feature", product+"/"+feature, nil, map[string]any{
		"product": product, "feature": feature, "reason": body.Reason,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"product": product, "feature": feature, "killed": true})
}

// handlePlatformClearKillSwitch: DELETE /api/v1/platform/kill-switch
// {product, feature}. Lifts a kill switch.
func (s *Server) handlePlatformClearKillSwitch(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	var body killSwitchBody
	if err := decodeJSON(w, r, &body); err != nil {
		writeError(w, r, http.StatusBadRequest, "malformed request")
		return
	}
	product := strings.TrimSpace(body.Product)
	feature := strings.TrimSpace(body.Feature)
	if !validProduct(product) || feature == "" {
		writeError(w, r, http.StatusBadRequest, "product and feature are required")
		return
	}
	if err := s.db.ClearKillSwitch(r.Context(), product, feature); err != nil {
		s.fail(w, r, err)
		return
	}
	s.auditPlatformAct(r, "platform.kill_switch.clear", "feature", product+"/"+feature, nil, map[string]any{
		"product": product, "feature": feature,
	})
	writeJSON(w, r, http.StatusOK, map[string]any{"product": product, "feature": feature, "killed": false})
}

// --- Platform audit --------------------------------------------------------

// handlePlatformListAudit: GET /api/v1/platform/audit. Reads the platform
// audit chain, newest first, so an operator (or a reviewer) can see every
// superadmin act. Optional ?action= filter.
func (s *Server) handlePlatformListAudit(w http.ResponseWriter, r *http.Request) {
	if !s.platformAuthorized(w, r) {
		return
	}
	entries, err := s.db.ListPlatformAudit(r.Context(), store.PlatformAuditFilter{
		Action: strings.TrimSpace(r.URL.Query().Get("action")),
	})
	if err != nil {
		s.fail(w, r, err)
		return
	}
	writeJSON(w, r, http.StatusOK, map[string]any{"entries": entries})
}

// --- helpers ---------------------------------------------------------------

// validProduct is the one shape check the handlers share: the two products the
// deployment sells. The DB has the same CHECK, but failing here gives a 400
// with a clear message rather than a 500 from a constraint violation.
func validProduct(p string) bool {
	return p == string(billing.ProductDLP) || p == string(billing.ProductPatcher)
}

// killSetFor loads the current kill switches into a billing.KillSet for the
// request path. On any store error it returns an empty set (killing nothing):
// a transient failure to read the override must not read as "every feature is
// killed", which would take the whole deployment down -- fail open, the same
// direction the account-state gate fails.
func (s *Server) killSetFor(ctx context.Context) billing.KillSet {
	rows, err := s.db.ListKillSwitches(ctx)
	if err != nil {
		s.log.Warn("could not load kill switches; applying none", "err", err)
		return billing.KillSet{}
	}
	pairs := map[billing.Product][]billing.Feature{}
	for _, k := range rows {
		pairs[billing.Product(k.Product)] = append(pairs[billing.Product(k.Product)], billing.Feature(k.Feature))
	}
	return billing.NewKillSet(pairs)
}
