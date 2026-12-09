// Package flags is the operator's feature flags (PRD 23): how new code is
// dark-launched, separately from what a customer has paid for.
//
// Three things in this codebase can turn a feature off and they must not be
// confused:
//
//   - An entitlement (internal/server/billing) is commercial: the customer
//     bought it or did not. Changing one changes an invoice.
//   - A kill switch (migration 0074) is an emergency: a paid feature taken
//     away from everyone because it is broken.
//   - A flag (this package) is a release tool: the code ships, and the
//     operator decides who sees it -- one tenant first, then a few, then
//     everyone -- without shipping again. A flag never grants something a
//     licence does not: callers check the entitlement as well where there is
//     one.
//
// The catalogue of flags is code, below: a flag is added with the feature it
// guards and removed when the feature is simply on. The operator's overrides
// live in the database (migration 0591): a tenant override beats the
// deployment-wide one, which beats the default here.
package flags

import (
	"context"
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Flag is one entry of the catalogue.
type Flag struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	// Default is the state with no override. A dark launch defaults to false.
	Default bool `json:"default"`
	// Stage is "dark" (off unless turned on), "rollout" (on for some) or
	// "on" (on by default, kept as a way to turn it off for one tenant).
	Stage string `json:"stage"`
}

// The flags. Names are what the console and the API use; keep them stable.
const (
	// UnifiedEdition shows the Unified edition (DLP + Patch & Vulnerability)
	// on the billing page and lets an owner choose it. Dark until the
	// operator has pricing agreed for the tenant's market.
	UnifiedEdition = "unified_edition"
	// BetaReleaseChannel lets a workspace put its agents and its release
	// notes on the beta channel. Dark: beta is offered to design partners.
	BetaReleaseChannel = "beta_release_channel"
	// SupportBundles is the owner's "Prepare a support bundle" button. On by
	// default; an operator can hide it for a tenant whose contract forbids
	// sending diagnostics to the vendor at all.
	SupportBundles = "support_bundles"
	// ConfigBaselines is the configuration baselines page (PRD 7.20), the
	// newest patch-side feature. On by default, kept switchable while it
	// settles in the field.
	ConfigBaselines = "config_baselines"
)

var catalogue = []Flag{
	{Name: UnifiedEdition, Default: false, Stage: "dark",
		Description: "Offer the Unified edition (DLP + Patch & Vulnerability, with cross-module risk) on the billing page."},
	{Name: BetaReleaseChannel, Default: false, Stage: "dark",
		Description: "Let the workspace choose the beta channel for agent updates and release notes."},
	{Name: SupportBundles, Default: true, Stage: "on",
		Description: "Show owners the button to prepare a consented support bundle."},
	{Name: ConfigBaselines, Default: true, Stage: "on",
		Description: "Show the configuration baselines page and its API."},
}

// Catalogue lists every flag, by name.
func Catalogue() []Flag {
	out := append([]Flag(nil), catalogue...)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Known reports whether name is a flag in the catalogue. Overrides for an
// unknown name are refused: a typo must not silently do nothing.
func Known(name string) bool {
	for _, f := range catalogue {
		if f.Name == name {
			return true
		}
	}
	return false
}

// Resolve applies the precedence rule: tenant override, then global
// override, then default.
func Resolve(f Flag, global, tenant map[string]bool) bool {
	if v, ok := tenant[f.Name]; ok {
		return v
	}
	if v, ok := global[f.Name]; ok {
		return v
	}
	return f.Default
}

// Source reads overrides. *store.DB satisfies it.
type Source interface {
	FlagOverridesFor(ctx context.Context, tenantID uuid.UUID) (global, tenant map[string]bool, err error)
}

// Service evaluates flags for a tenant, with a short cache: a flag is read on
// many requests and changes a few times a year. Fifteen seconds is how long
// an operator waits for a flip to take effect on every replica.
type Service struct {
	src Source
	ttl time.Duration
	now func() time.Time

	mu    sync.Mutex
	cache map[uuid.UUID]cached
}

type cached struct {
	at     time.Time
	values map[string]bool
}

// New builds a service over src.
func New(src Source) *Service {
	return &Service{src: src, ttl: 15 * time.Second, now: time.Now, cache: map[uuid.UUID]cached{}}
}

// NewFromStore is New for the usual source.
func NewFromStore(db *store.DB) *Service { return New(db) }

// For returns every flag's value for a tenant. On a read failure the
// defaults are returned: a database blip must not dark-launch something off
// that was on, or on that was off, so the default is the safe middle.
func (s *Service) For(ctx context.Context, tenantID uuid.UUID) map[string]bool {
	if s == nil {
		return defaults()
	}
	s.mu.Lock()
	c, ok := s.cache[tenantID]
	s.mu.Unlock()
	if ok && s.now().Sub(c.at) < s.ttl {
		return c.values
	}
	global, tenant, err := s.src.FlagOverridesFor(ctx, tenantID)
	if err != nil {
		return defaults()
	}
	out := make(map[string]bool, len(catalogue))
	for _, f := range catalogue {
		out[f.Name] = Resolve(f, global, tenant)
	}
	s.mu.Lock()
	s.cache[tenantID] = cached{at: s.now(), values: out}
	s.mu.Unlock()
	return out
}

// Enabled is one flag for one tenant. An unknown name is false.
func (s *Service) Enabled(ctx context.Context, tenantID uuid.UUID, name string) bool {
	return s.For(ctx, tenantID)[name]
}

// Invalidate drops the cache, so this replica sees a flip at once. Other
// replicas see it within the cache TTL.
func (s *Service) Invalidate() {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.cache = map[uuid.UUID]cached{}
	s.mu.Unlock()
}

func defaults() map[string]bool {
	out := make(map[string]bool, len(catalogue))
	for _, f := range catalogue {
		out[f.Name] = f.Default
	}
	return out
}
