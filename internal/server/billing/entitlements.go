package billing

import (
	"context"
	"errors"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Entitlements: what each plan pays for, as the server enforces it. The
// feature lists on Plans are the board's copy; this is the rule behind it,
// and the two must say the same thing.

// Feature is something a plan includes or does not.
type Feature string

const (
	FeatureAIPrompt  Feature = "ai_prompt"
	FeatureEDM       Feature = "edm"
	FeatureSIEM      Feature = "siem"
	FeatureTicketing Feature = "ticketing"
	FeatureSSO       Feature = "sso"
)

// AllFeatures is every gated feature, in the order the console lists them.
var AllFeatures = []Feature{FeatureAIPrompt, FeatureEDM, FeatureSIEM, FeatureTicketing, FeatureSSO}

// Includes is the features a plan includes, in AllFeatures order.
func Includes(plan string) []Feature {
	out := []Feature{}
	for _, f := range AllFeatures {
		if Allows(plan, f) {
			out = append(out, f)
		}
	}
	return out
}

// FeatureNames are how the console and error messages name a feature.
var FeatureNames = map[Feature]string{
	FeatureAIPrompt:  "AI-prompt monitoring",
	FeatureEDM:       "EDM datasets",
	FeatureSIEM:      "SIEM export",
	FeatureTicketing: "Ticketing",
	FeatureSSO:       "Single sign-on",
}

// teamFeatures are the board's "AI-prompt channel, EDM datasets" and "SIEM,
// ticketing, SSO": on Team and above, not on Starter.
var teamFeatures = map[Feature]bool{
	FeatureAIPrompt: true, FeatureEDM: true, FeatureSIEM: true,
	FeatureTicketing: true, FeatureSSO: true,
}

// starterRetentionDays is the board's "30-day retention".
const starterRetentionDays = 30

// EffectivePlan is the plan whose entitlements a workspace has now. A trial
// has those of the plan it is a trial of -- sign-up's choice, held in
// pending_plan -- or Team when none was recorded. A paid plan's pending_plan
// is a downgrade waiting for the period to end and changes nothing yet.
func EffectivePlan(plan string, pendingPlan *string) string {
	if plan != PlanTrial {
		return plan
	}
	if pendingPlan != nil {
		if _, ok := Find(*pendingPlan); ok {
			return *pendingPlan
		}
	}
	return PlanTeam
}

// Allows reports whether an effective plan includes a feature. Cancelled and
// unknown plans include nothing: a typo in the column must never unlock what
// was not paid for.
func Allows(plan string, f Feature) bool {
	switch plan {
	case PlanTeam, PlanEnterprise:
		return true
	case PlanStarter:
		return !teamFeatures[f]
	default:
		return false
	}
}

// RequiredPlan is the cheapest plan that includes a feature, for the
// "available on Team" message.
func RequiredPlan(f Feature) Plan {
	for _, p := range Plans {
		if Allows(p.Key, f) {
			return p
		}
	}
	return Plans[len(Plans)-1]
}

// RetentionCapDays is the most days of history a plan keeps, 0 for no cap.
// Only Starter is capped: Team's "1-year" and Enterprise's "7-year" are
// promises of at least that much, and the shipped default already meets
// Team's, so a cap there could only ever delete what a customer paid to keep.
func RetentionCapDays(plan string) int {
	if plan == PlanStarter {
		return starterRetentionDays
	}
	return 0
}

// CappedRetentionDays is configured retention shortened to the plan's cap.
func CappedRetentionDays(plan string, configured int) int {
	if c := RetentionCapDays(plan); c > 0 && (configured <= 0 || configured > c) {
		return c
	}
	return configured
}

// TenantAllows is the feature gate for a background worker that has a tenant
// id and a store but no request: the SIEM forwarder, the ticket auto-filer.
//
// It now resolves through the owning product's entitlement rather than the
// tenant's plan: f is allowed when it is one of that product's always-on
// defaults, or when the tenant's entitlement for that product lists it. The
// signature is unchanged, so the two worker call sites that pass
// (ctx, db, tenantID, feature) are untouched.
//
// It fails OPEN on a store error, exactly as the plan-era version did -- a
// database blip must not read as "this customer stopped paying", and a
// private/self-hosted edition is licensed rather than billed, so its workers
// leave this hook unset and never reach here. A tenant with no entitlement
// row for the product (pgx.ErrNoRows) is a real answer, not a blip: it keeps
// only the product's defaults, so a paid feature there is correctly denied.
//
// Tenancy audit (FEAT-002): this reads tenant_entitlements directly and does
// NOT consult the licence grant, so it must never run on-prem, where that
// table is empty and a paid feature would be wrongly denied. That is enforced
// at the call sites, not here: cmd/dssone-server/main.go wires its only two
// callers -- the SIEM forwarder's plan check and the ticketing sweep's
// TicketingPlanAllows -- ONLY under `cfg.tenancy != "single"`. On-prem both
// hooks stay nil, so the SIEM forwarder and the ticket auto-filer always run
// (the private edition is licensed, not billed), and this function is
// unreachable. Changing that gate without threading an on-prem grant lookup
// through here would reintroduce the empty-DB-reads-as-unpaid bug this task
// closed. See TestTenantAllowsDeniesPaidWithoutEntitlement.
func TenantAllows(ctx context.Context, db *store.DB, tenantID uuid.UUID, f Feature) bool {
	product := FeatureProduct(f)
	for _, d := range DefaultFeatures(product) {
		if d == f {
			return true
		}
	}
	// A DLP feature is also allowed by the tenant's plan, which is what the
	// console and the API gate on (api.planAllows). The workers used to read
	// only tenant_entitlements, and no hosted tenant has a "dlp" row, so on a
	// trial the page said SIEM was on, saved the destination, and the forwarder
	// then paused it as "not on your plan" and never sent anything. One answer
	// from both sides: the plan, or an additive grant.
	planAllows := func() bool {
		if product != ProductDLP {
			return false
		}
		a, err := db.TenantAccount(ctx, tenantID)
		if err != nil {
			return true // a blip is not an unpaid customer; see below
		}
		return Allows(EffectivePlan(a.Plan, a.PendingPlan), f)
	}
	ent, err := db.TenantEntitlement(ctx, tenantID, string(product))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return planAllows()
		}
		return true
	}
	for _, allowed := range ent.AllowedFeatures {
		if Feature(allowed) == f {
			return true
		}
	}
	return planAllows()
}

// TenantRetentionCap is RetentionCapDays for a tenant, for the retention
// sweeper. On a store error it reports no cap: the safe direction for a
// worker that deletes is to keep, and the next pass will apply the cap.
func TenantRetentionCap(ctx context.Context, db *store.DB, tenantID uuid.UUID) int {
	a, err := db.TenantAccount(ctx, tenantID)
	if err != nil {
		return 0
	}
	return RetentionCapDays(EffectivePlan(a.Plan, a.PendingPlan))
}
