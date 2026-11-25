package ingest

import (
	"context"
	"sync"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// Whether a match opens an incident.
//
// The verdict rule -- warn and stronger open one, allow and log do not
// (policy.Verdict.OpensIncidentByDefault) -- is what every event starts with
// in validate, and what it keeps unless the policy's own "Open an incident"
// choice (action.create_incident) can be read and trusted. That takes all of:
//
//   - the event names a policy and the bundle that decided it;
//   - that bundle exists and carries the cutover marker
//     (policy_bundles.honours_create_incident, migration 0124): bundles
//     published before the upgrade were compiled from create_incident values
//     that never decided anything, so their events keep the verdict rule;
//   - the policy is in that bundle's manifest;
//   - the policy was not staged: a simulate or notify stage clears
//     create_incident in the compiled rule (policy.ApplyStage), and a
//     notify-stage warning has always opened an incident;
//   - the event's verdict is the policy's compiled verdict: an event an
//     exception suppressed names the policy but reports the bundle's default
//     verdict, and is not the policy matching.
//
// Anything else -- including a database error -- falls back to the verdict
// rule rather than failing the event or guessing.

// incidentRuleCacheSize bounds how many bundles' rules are held. A tenant has
// a handful of live bundles at a time; this is room for many tenants.
const incidentRuleCacheSize = 1024

type incidentRuleKey struct {
	tenant  uuid.UUID
	version int64
}

type bundleIncidentRules struct {
	honoured bool
	rules    map[uuid.UUID]store.BundleIncidentRule
}

// incidentRuleCache holds what BundleIncidentRules returned per (tenant,
// bundle version). A published bundle is never updated, so an entry never
// goes stale; only answers for bundles that exist are kept, and errors never.
type incidentRuleCache struct {
	mu sync.Mutex
	m  map[incidentRuleKey]bundleIncidentRules
}

func (c *incidentRuleCache) get(k incidentRuleKey) (bundleIncidentRules, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, ok := c.m[k]
	return r, ok
}

func (c *incidentRuleCache) put(k incidentRuleKey, r bundleIncidentRules) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = make(map[incidentRuleKey]bundleIncidentRules)
	}
	if _, ok := c.m[k]; !ok && len(c.m) >= incidentRuleCacheSize {
		for old := range c.m { // any one; all are equally cheap to read again
			delete(c.m, old)
			break
		}
	}
	c.m[k] = r
}

// incidentRulesFor reads one bundle's rules, from the cache when it can. ok
// is false when there is nothing to act on: no such bundle, or the read
// failed.
func (s *Service) incidentRulesFor(ctx context.Context, tenant uuid.UUID, version int64) (bundleIncidentRules, bool) {
	k := incidentRuleKey{tenant, version}
	if r, ok := s.incidentRules.get(k); ok {
		return r, true
	}
	honoured, found, rules, err := s.db.BundleIncidentRules(ctx, tenant, version)
	if err != nil || !found {
		return bundleIncidentRules{}, false
	}
	r := bundleIncidentRules{honoured: honoured, rules: rules}
	s.incidentRules.put(k, r)
	return r, true
}

// batchIncidentRules memoises incidentRulesFor for one batch, misses
// included, so a batch naming a bundle the server cannot read costs one
// query rather than one per event.
type batchIncidentRules map[int64]*bundleIncidentRules

func (b batchIncidentRules) lookup(ctx context.Context, s *Service, tenant uuid.UUID, version int64) *bundleIncidentRules {
	if r, ok := b[version]; ok {
		return r
	}
	var out *bundleIncidentRules
	if r, ok := s.incidentRulesFor(ctx, tenant, version); ok {
		out = &r
	}
	b[version] = out
	return out
}

// applyIncidentChoice replaces the verdict rule's answer on incoming with
// the policy's own create_incident when every condition above holds.
func (s *Service) applyIncidentChoice(ctx context.Context, tenant uuid.UUID, incoming *store.IncomingEvent, memo batchIncidentRules) {
	if incoming.PolicyID == nil || incoming.BundleVersion <= 0 {
		return
	}
	r := memo.lookup(ctx, s, tenant, incoming.BundleVersion)
	if r == nil || !r.honoured {
		return
	}
	rule, ok := r.rules[*incoming.PolicyID]
	if !ok || rule.Staged || rule.Verdict != incoming.Verdict {
		return
	}
	incoming.CreateIncident = rule.CreateIncident
}

// opensIncidentByDefault is the verdict rule, on the ingest form of a
// verdict.
func opensIncidentByDefault(verdict string) bool {
	return policy.Verdict(verdict).OpensIncidentByDefault()
}
