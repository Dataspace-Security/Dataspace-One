package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/tenancy"
	"github.com/google/uuid"
)

// Weakening a policy that is on -- switching it off, moving it to a weaker
// stage, lowering its verdict, or narrowing what it matches (take the
// detector out, drop the channel, empty the destination: a policy that still
// reads "Enforce" on the Policies page stops firing) -- is held to the same
// step-up as deleting it. One ranking, policyWeakening, for every way in:
//
//   - PUT /api/v1/policies/{id}, the editor's save (enabled, verdict, match);
//   - POST /api/v1/policies/{id}/enabled, the row's on/off switch;
//   - POST /api/v1/policies/{id}/stage, the Stage menu;
//   - a policies-as-code apply (importWeakens), which also asks for any
//     prune.
//
// A policy that is not on (disabled, or simulating) asks for nothing, and
// neither does creating one or strengthening one.

// policyIsOn reports whether a policy is one a person relies on: enabled,
// and notifying or enforcing rather than simulating.
func policyIsOn(enabled bool, stage string) bool {
	return enabled && policy.Stage(stage) != policy.StageSimulate
}

// storedPolicy is a policy as it stands, for policyWeakening to compare with.
type storedPolicy struct {
	Name     string
	Enabled  bool
	Stage    string
	Document []byte // the current version's document as stored
}

// policyAfter is what an edit leaves a policy as. Document is nil when the
// edit does not touch the rule (the on/off switch, the Stage menu).
type policyAfter struct {
	Enabled  bool
	Stage    string
	Document *policy.PolicyDocument
}

// policyWeakening lists how an edit weakens a policy that is on, each line
// prefixed with the policy's name, or nothing when the policy is not on:
//
//   - enabled turned off;
//   - a weaker stage (stageRank: enforce -> notify -> simulate);
//   - a weaker verdict (policy.VerdictRank: block -> warn, say);
//   - a narrower match (matchNarrowing).
func (s *Server) policyWeakening(ctx context.Context, tenantID uuid.UUID, before storedPolicy, after policyAfter) ([]string, error) {
	if !policyIsOn(before.Enabled, before.Stage) {
		return nil, nil
	}
	var out []string
	add := func(why string) { out = append(out, before.Name+": "+why) }
	if !after.Enabled {
		add("disabled")
	}
	if next := stageOf(policy.Stage(after.Stage)); stageRank(next) < stageRank(before.Stage) {
		add("stage " + stageOf(policy.Stage(before.Stage)) + " -> " + next)
	}
	if after.Document == nil {
		return out, nil
	}
	var have policy.PolicyDocument
	if len(before.Document) > 0 {
		if err := json.Unmarshal(before.Document, &have); err != nil {
			// A stored document that does not read is not one we can say
			// is wider or narrower; ask.
			add("the stored rule could not be read to compare")
			return out, nil
		}
	}
	if policy.VerdictRank(after.Document.Action.Verdict) < policy.VerdictRank(have.Action.Verdict) {
		add("verdict " + string(have.Action.Verdict) + " -> " + string(after.Document.Action.Verdict))
	}
	unknown, err := s.unknownDetectors(ctx, tenantID, after.Document.Match)
	if err != nil {
		return nil, err
	}
	for _, why := range matchNarrowing(have.Match, after.Document.Match, unknown) {
		add(why)
	}
	return out, nil
}

// storedPolicyFor reads one policy as it stands (its stage included, which
// GetPolicy does not carry). found is false for a policy that is not there,
// which the caller leaves to its own store call to answer 404.
func (s *Server) storedPolicyFor(ctx context.Context, tenantID, policyID uuid.UUID) (storedPolicy, bool, error) {
	all, err := s.db.PoliciesAsCode(ctx, tenantID)
	if err != nil {
		return storedPolicy{}, false, err
	}
	for _, p := range all {
		if p.ID == policyID {
			return storedPolicy{Name: p.Name, Enabled: p.Enabled, Stage: p.Stage, Document: p.Document}, true, nil
		}
	}
	return storedPolicy{}, false, nil
}

// singlePolicyWeakening is policyWeakening for the single-policy endpoints:
// it reads the policy, applies after to it via edit, and asks for step-up
// (action) when the result weakens a policy that is on. It writes any
// refusal itself; ok false means stop. The weakens list goes on the act's
// audit row.
func (s *Server) singlePolicyWeakening(w http.ResponseWriter, r *http.Request, p tenancy.Principal,
	policyID uuid.UUID, action string, edit func(before storedPolicy) policyAfter) (weakens []string, ok bool) {
	before, found, err := s.storedPolicyFor(r.Context(), p.TenantID, policyID)
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	if !found {
		return nil, true
	}
	weakens, err = s.policyWeakening(r.Context(), p.TenantID, before, edit(before))
	if err != nil {
		s.fail(w, r, err)
		return nil, false
	}
	if len(weakens) > 0 && !s.requireStepUp(w, r, p, action) {
		return nil, false
	}
	return weakens, true
}

// unknownDetectors lists the detectors a match names that neither this
// deployment's pack nor the tenant's custom detectors define. Without a
// pack list (some tests) only custom detectors are checked, as in
// referencesResolve.
func (s *Server) unknownDetectors(ctx context.Context, tenantID uuid.UUID, match policy.Condition) ([]string, error) {
	var refs matchRefs
	refs.collect(match)
	var custom []string
	if slices.ContainsFunc(refs.detectors, func(id string) bool { return strings.HasPrefix(id, detection.CustomPrefix) }) {
		ids, err := s.customDetectorIDs(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		custom = ids
	}
	var out []string
	for _, id := range refs.detectors {
		switch {
		case strings.HasPrefix(id, detection.CustomPrefix):
			if !slices.Contains(custom, id) {
				out = append(out, id)
			}
		case len(s.content.Detectors) > 0 && !slices.Contains(s.content.Detectors, id):
			out = append(out, id)
		}
	}
	return out, nil
}

// matchRefs is every detector, channel and destination a match names,
// anywhere in its tree.
type matchRefs struct {
	detectors, data, channels, destinations []string
}

func (m *matchRefs) collect(c policy.Condition) {
	for _, sub := range c.All {
		m.collect(sub)
	}
	for _, sub := range c.Any {
		m.collect(sub)
	}
	if c.Not != nil {
		m.collect(*c.Not)
	}
	for _, ch := range c.Channel {
		m.channels = append(m.channels, string(ch))
	}
	if d := c.Data; d != nil {
		if d.Detector != "" {
			m.detectors = append(m.detectors, d.Detector)
		}
		if d.Dataset != "" {
			m.data = append(m.data, "dataset "+d.Dataset)
		}
		if d.Fingerprint != "" {
			m.data = append(m.data, "fingerprint "+d.Fingerprint)
		}
	}
	if d := c.Destination; d != nil {
		for _, v := range d.Kinds {
			m.destinations = append(m.destinations, "kind "+v)
		}
		for _, v := range d.Domains {
			m.destinations = append(m.destinations, "domain "+v)
		}
		for _, v := range d.Groups {
			m.destinations = append(m.destinations, "group "+v)
		}
		for _, v := range d.USBVIDs {
			m.destinations = append(m.destinations, "usb vid "+v)
		}
		for _, v := range d.USBPIDs {
			m.destinations = append(m.destinations, "usb pid "+v)
		}
	}
}

// matchNarrowing lists how next matches less than before:
//
//   - a detector, dataset or fingerprint before names that next does not;
//   - a channel before names that next does not;
//   - a destination (kind, domain, group, USB vendor or product) before
//     names that next does not;
//   - a detector next names that is not defined (unknown), which never
//     fires.
//
// Adding to a list, or leaving it as it was, is not listed. The comparison
// is of what the whole tree names, not of its shape: removing a name from
// under a "not", or taking a data condition out altogether, reads as
// narrowing too and asks for step-up -- the cautious side to be wrong on.
// Introducing a restriction a match did not have (a first channel, say) is
// not detected.
//
// Known, accepted limit: raising a threshold (min_count, min_confidence)
// or adding an AND condition also narrows a rule, but is not flagged as
// weakening yet. To be revisited with the W5 tuning work.
func matchNarrowing(before, next policy.Condition, unknown []string) []string {
	var b, n matchRefs
	b.collect(before)
	n.collect(next)
	var out []string
	removed := func(kind string, had, has []string) {
		for _, v := range had {
			why := strings.TrimSpace(kind+" "+v) + " removed"
			if !slices.Contains(has, v) && !slices.Contains(out, why) {
				out = append(out, why)
			}
		}
	}
	removed("detector", b.detectors, n.detectors)
	removed("", b.data, n.data)
	removed("channel", b.channels, n.channels)
	removed("destination", b.destinations, n.destinations)
	for _, id := range unknown {
		out = append(out, "detector "+id+" is not defined, so the rule cannot fire")
	}
	return out
}
