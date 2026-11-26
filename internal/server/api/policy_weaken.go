package api

import (
	"context"
	"encoding/json"
	"slices"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/google/uuid"
)

// Narrowing a live policy's match is a way to switch it off without
// touching its enabled flag, its stage or its verdict: take the detector
// out, drop the channel, empty the destination, and a policy that still
// reads "Enforce" on the Policies page stops firing. So an edit that
// narrows the match of a policy that is on (enabled, and at notify or
// enforce) is held to the same step-up as deleting it -- on both ways in,
// PUT /api/v1/policies/{id} and a policies-as-code apply, through
// policyMatchWeakening.

// policyIsOn reports whether a policy is one whose match a person relies
// on: enabled, and notifying or enforcing rather than simulating.
func policyIsOn(enabled bool, stage string) bool {
	return enabled && policy.Stage(stage) != policy.StageSimulate
}

// policyMatchWeakening lists how next narrows the stored match of a live
// policy (matchNarrowing), or nothing when the policy is not live. storedDoc
// is the current version's document as stored. It is the one check both the
// single-policy edit and the import use.
func (s *Server) policyMatchWeakening(ctx context.Context, tenantID uuid.UUID, name string, enabled bool,
	stage string, storedDoc []byte, next policy.Condition) ([]string, error) {
	if !policyIsOn(enabled, stage) {
		return nil, nil
	}
	var have policy.PolicyDocument
	if len(storedDoc) > 0 {
		if err := json.Unmarshal(storedDoc, &have); err != nil {
			// A stored document that does not read is not one we can say
			// is wider or narrower; ask.
			return []string{name + ": the stored rule could not be read to compare"}, nil
		}
	}
	unknown, err := s.unknownDetectors(ctx, tenantID, next)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, why := range matchNarrowing(have.Match, next, unknown) {
		out = append(out, name+": "+why)
	}
	return out, nil
}

// updateNarrowsMatch is policyMatchWeakening for PUT /policies/{id}: it
// reads the policy as stored (enabled, stage, current document) and compares
// next with it. A policy it does not find gives nothing to compare.
func (s *Server) updateNarrowsMatch(ctx context.Context, tenantID, policyID uuid.UUID, next policy.Condition) ([]string, error) {
	stored, err := s.db.PoliciesAsCode(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	for _, p := range stored {
		if p.ID == policyID {
			return s.policyMatchWeakening(ctx, tenantID, p.Name, p.Enabled, p.Stage, p.Document, next)
		}
	}
	return nil, nil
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
