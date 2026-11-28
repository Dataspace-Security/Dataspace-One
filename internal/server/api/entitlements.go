package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Plan entitlements on the request path. The rule is
// internal/server/billing/entitlements.go; this applies it.
//
// What a gate here refuses is starting or changing a paid feature. What a
// workspace already has is not torn down by a downgrade: the delivery
// workers and the bundle build skip it, and the console says so, but
// nothing configured is deleted and nobody is signed out.

// planAllows reports whether a tenant's plan includes a feature.
//
// Always true on the private edition: a self-hosted deployment is licensed,
// not billed, and its tenant row carries the column default "trial" rather
// than anything it bought. Fails open on a store error, as serveAuthenticated
// does, and for the same reason.
func (s *Server) planAllows(ctx context.Context, tenantID uuid.UUID, f billing.Feature) bool {
	if s.singleTenant {
		return true
	}
	facts, err := s.accountFacts(ctx, tenantID)
	if err != nil {
		s.log.Warn("plan unavailable; allowing the feature", "err", err, "tenant", tenantID, "feature", f)
		return true
	}
	return billing.Allows(billing.EffectivePlan(facts.Plan, facts.PendingPlan), f)
}

// requireFeature refuses the request with 402 when the plan does not include
// f, and reports whether the handler may proceed.
func (s *Server) requireFeature(w http.ResponseWriter, r *http.Request, p tenancy.Principal, f billing.Feature) bool {
	if s.planAllows(r.Context(), p.TenantID, f) {
		return true
	}
	writePlanRequired(w, r, f)
	return false
}

// writePlanRequired is 402 Payment Required: the caller may do this and the
// workspace exists, but its plan does not include it. The body names the
// feature and the plan that does, so the console can say "on Team" and link
// to Billing without parsing the message.
func writePlanRequired(w http.ResponseWriter, r *http.Request, f billing.Feature) {
	need := billing.RequiredPlan(f)
	writePlanRequiredMsg(w, r, f, billing.FeatureNames[f]+" is on the "+need.Name+
		" plan. An owner can upgrade under Billing & plan.")
}

func writePlanRequiredMsg(w http.ResponseWriter, r *http.Request, f billing.Feature, msg string) {
	need := billing.RequiredPlan(f)
	writeJSON(w, r, http.StatusPaymentRequired, map[string]any{
		"error":         msg,
		"feature":       string(f),
		"required_plan": need.Key,
		"request_id":    RequestIDFrom(r.Context()),
	})
}

// rulesBeyondPlan names the enabled policies that use a feature the plan
// does not include -- rules written on a trial or before a downgrade -- and
// the first such feature. Empty when every enabled rule is within the plan.
func (s *Server) rulesBeyondPlan(ctx context.Context, tenantID uuid.UUID) (billing.Feature, []string, error) {
	enabled, err := s.db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return "", nil, fmt.Errorf("list enabled policies: %w", err)
	}
	rules := make([]planRule, 0, len(enabled))
	for _, p := range enabled {
		var doc policy.PolicyDocument
		if err := json.Unmarshal(p.Document, &doc); err != nil {
			return "", nil, fmt.Errorf("policy %s: %w", p.ID, err)
		}
		rules = append(rules, planRule{Name: p.Name, Match: doc.Match})
	}
	return s.rulesBeyondPlanIn(ctx, tenantID, rules)
}

// planRule is a rule as the plan gate reads it: a name to report and the
// condition tree that may use a paid feature.
type planRule struct {
	Name  string
	Match policy.Condition
}

// rulesBeyondPlanIn is rulesBeyondPlan over a given set of rules -- the
// enabled policies for a publish, an earlier bundle's for a restore. A
// restore ships old rules, and old rules may predate a downgrade.
func (s *Server) rulesBeyondPlanIn(ctx context.Context, tenantID uuid.UUID, rules []planRule) (billing.Feature, []string, error) {
	edm := s.planAllows(ctx, tenantID, billing.FeatureEDM)
	ai := s.planAllows(ctx, tenantID, billing.FeatureAIPrompt)
	if edm && ai {
		return "", nil, nil
	}
	var feature billing.Feature
	var names []string
	for _, p := range rules {
		var detectors, datasets, fingerprints, groups []string
		collectReferences(p.Match, &detectors, &datasets, &fingerprints, &groups)
		var f billing.Feature
		switch {
		case !edm && len(datasets) > 0:
			f = billing.FeatureEDM
		case !ai && namesAIChannel(p.Match):
			f = billing.FeatureAIPrompt
		default:
			continue
		}
		if feature == "" {
			feature = f
		}
		names = append(names, fmt.Sprintf("%q", p.Name))
	}
	return feature, names, nil
}
