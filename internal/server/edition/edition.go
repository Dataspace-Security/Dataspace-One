// Package edition classifies which edition a running deployment is, from the
// three facts that decide it, and nothing else. It is deliberately pure: no
// store, no licence, no billing, no network. One binary ships both editions --
// the SaaS multi-tenant control plane and the private single-tenant one -- and
// which it behaves as is not a build flag but a runtime reading of how it was
// started. Keeping that reading in one small, DB-free function means the
// startup self-check line and any later caller agree on the classification
// rather than each re-deriving it.
package edition

// Edition is the classification of a running deployment: which topology it is,
// where its entitlement authority lives, and whether the patch control plane is
// on. It is a plain value computed by Resolve; it holds no services.
type Edition struct {
	// Mode is "private" for a single-tenant on-prem deployment, "saas" for the
	// hosted multi-tenant one.
	Mode string

	// EntitlementSource is "licence" when the signed on-prem licence is the
	// authority on entitlement (single-tenant with a licence loaded), else
	// "catalogue" -- the hosted deployment reads the DB catalogue / billing.
	EntitlementSource string

	// PatchEnabled is whether the patch control plane is configured on.
	PatchEnabled bool
}

// Resolve classifies a deployment from the three facts that decide it.
//
// Mode is "private" when tenancy is single, else "saas". EntitlementSource is
// "licence" only when the deployment is single-tenant AND a licence is
// configured -- a licensed multi-tenant deployment still reads the catalogue,
// and a single-tenant deployment with no licence is classified "catalogue" even
// though startup rejects it elsewhere, because Resolve only classifies and does
// not enforce. PatchEnabled tracks patchRepoConfigured on its own.
func Resolve(tenancy string, licenceConfigured, patchRepoConfigured bool) Edition {
	mode := "saas"
	if tenancy == "single" {
		mode = "private"
	}
	entitlementSource := "catalogue"
	if tenancy == "single" && licenceConfigured {
		entitlementSource = "licence"
	}
	return Edition{
		Mode:              mode,
		EntitlementSource: entitlementSource,
		PatchEnabled:      patchRepoConfigured,
	}
}

// LogArgs returns the edition as slog key/value pairs for the startup line.
func (e Edition) LogArgs() []any {
	return []any{
		"mode", e.Mode,
		"entitlement_source", e.EntitlementSource,
		"patch_enabled", e.PatchEnabled,
	}
}
