package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/dataspace-security/dssone/internal/detection"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/billing"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// unresolvedReference is an author's mistake: a name in the rule that this
// tenant does not have. Kept apart from a lookup failure so a database blip is
// a 500 and a retry, never a 400 telling someone their dataset does not exist.
type unresolvedReference struct{ msg string }

func (e unresolvedReference) Error() string { return e.msg }

// referencesResolve refuses a rule that names a detector, dataset,
// fingerprint or destination group this tenant does not have.
//
// Each of those compiles, signs, ships to every agent and never fires: a
// detector id the engine does not know matches nothing, and a dataset or
// fingerprint with no index behind it has nothing to match against. The rule
// sits on the Policies page looking enabled, and the only symptom is an
// incident that never opens. conditionNamesKnownVocabulary closes the same gap
// for channels and destination kinds, which are fixed; these depend on what
// this deployment loaded and what this tenant uploaded, so they need the server.
//
// A destination group expands to nothing when it is absent at bundle time
// (the same fail-open a deleted dataset takes), so the name is checked here
// rather than left to a rule that looked enabled but never fired.
func (s *Server) referencesResolve(ctx context.Context, tenantID uuid.UUID, match policy.Condition) error {
	if err := s.deviceGroupsResolve(ctx, tenantID, policy.PolicyDocument{Match: match}); err != nil {
		return err
	}
	if err := s.directoryGroupsResolve(ctx, tenantID, match); err != nil {
		return err
	}
	if err := s.contextReferencesResolve(ctx, tenantID, match); err != nil {
		return err
	}
	var detectors, datasets, fingerprints, groups []string
	collectReferences(match, &detectors, &datasets, &fingerprints, &groups)

	// What the plan includes comes first: "upgrade" is the answer to a rule on
	// a dataset a Starter workspace kept from its trial, not "fix the name".
	if len(datasets) > 0 && !s.planAllows(ctx, tenantID, billing.FeatureEDM) {
		return planRequired{billing.FeatureEDM}
	}
	if namesAIChannel(match) && !s.planAllows(ctx, tenantID, billing.FeatureAIPrompt) {
		return planRequired{billing.FeatureAIPrompt}
	}

	// An empty list means the server was built without one (some tests), not
	// that no detector exists; checking against it would refuse everything.
	if err := s.confidenceReachable(match); err != nil {
		return err
	}
	// A tenant's own detectors are named "custom_<slug>" and exist only in
	// that tenant.
	var custom []string
	if slices.ContainsFunc(detectors, func(id string) bool { return strings.HasPrefix(id, detection.CustomPrefix) }) {
		ids, err := s.customDetectorIDs(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("list custom detectors: %w", err)
		}
		custom = ids
		for _, id := range detectors {
			if strings.HasPrefix(id, detection.CustomPrefix) && !slices.Contains(custom, id) {
				return unresolvedReference{fmt.Sprintf("data.detector: %q is not a detector defined in this "+
					"workspace, so the rule could never fire; define it under Custom detectors first", id)}
			}
		}
	}
	if known := s.content.Detectors; len(known) > 0 {
		for _, id := range detectors {
			if strings.HasPrefix(id, detection.CustomPrefix) {
				continue
			}
			if !slices.Contains(known, id) {
				sorted := slices.Sorted(slices.Values(known))
				return unresolvedReference{fmt.Sprintf("data.detector: %q is not a detector this deployment "+
					"has, so the rule could never fire; the detectors are %s", id, strings.Join(sorted, ", "))}
			}
		}
	}

	if len(datasets) > 0 {
		have, err := s.db.ListDatasets(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("list datasets: %w", err)
		}
		for _, name := range datasets {
			if !slices.ContainsFunc(have, func(d store.Dataset) bool { return d.Name == name }) {
				return unresolvedReference{fmt.Sprintf("data.dataset: no dataset named %q has been uploaded, "+
					"so the rule could never fire; upload it on the Datasets page first", name)}
			}
		}
	}

	if len(fingerprints) > 0 {
		have, err := s.db.ListFingerprints(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("list fingerprints: %w", err)
		}
		for _, name := range fingerprints {
			if !slices.ContainsFunc(have, func(f store.Fingerprint) bool { return f.Name == name }) {
				return unresolvedReference{fmt.Sprintf("data.fingerprint: no document named %q has been "+
					"fingerprinted, so the rule could never fire; upload it on the Fingerprints page first", name)}
			}
		}
	}

	if len(groups) > 0 {
		have, err := s.db.ListDestinationGroups(ctx, tenantID)
		if err != nil {
			return fmt.Errorf("list destination groups: %w", err)
		}
		for _, slug := range groups {
			if !slices.ContainsFunc(have, func(g store.DestinationGroup) bool { return g.Slug == slug }) {
				return unresolvedReference{fmt.Sprintf("destination.groups: no destination group named %q "+
					"exists in this workspace, so the rule would match no group; create it on the Destinations "+
					"page first", slug)}
			}
		}
	}
	return nil
}

// refuseReference answers referencesResolve's error: 400 for the author's
// mistake, 500 for anything else.
func (s *Server) refuseReference(w http.ResponseWriter, r *http.Request, err error) {
	var bad unresolvedReference
	if errors.As(err, &bad) {
		writeError(w, r, http.StatusBadRequest, bad.Error())
		return
	}
	var plan planRequired
	if errors.As(err, &plan) {
		writePlanRequired(w, r, plan.feature)
		return
	}
	s.fail(w, r, err)
}

// planRequired is a rule that uses something the workspace's plan does not
// include; refuseReference answers it with 402.
type planRequired struct{ feature billing.Feature }

func (e planRequired) Error() string { return string(e.feature) + " is not on this plan" }

// namesAIChannel reports whether a rule is written for the AI channels: it
// names ai_prompt or ai_response anywhere in its match. A rule that names no
// channel still sees AI events, and a clipboard rule still sees a paste into
// an AI app -- those are Starter's channels doing their job, and gating them
// would open a hole rather than close an upsell.
func namesAIChannel(c policy.Condition) bool {
	for _, ch := range c.Channel {
		if ch == policy.AIPrompt || ch == policy.AIResponse {
			return true
		}
	}
	for _, sub := range c.All {
		if namesAIChannel(sub) {
			return true
		}
	}
	for _, sub := range c.Any {
		if namesAIChannel(sub) {
			return true
		}
	}
	return c.Not != nil && namesAIChannel(*c.Not)
}

// collectReferences walks a condition the way the evaluator does, so a name
// buried under an any or a not is found the same as one at the top.
func collectReferences(c policy.Condition, detectors, datasets, fingerprints, groups *[]string) {
	for _, sub := range c.All {
		collectReferences(sub, detectors, datasets, fingerprints, groups)
	}
	for _, sub := range c.Any {
		collectReferences(sub, detectors, datasets, fingerprints, groups)
	}
	if c.Not != nil {
		collectReferences(*c.Not, detectors, datasets, fingerprints, groups)
	}
	if c.Data != nil {
		if c.Data.Detector != "" {
			*detectors = append(*detectors, c.Data.Detector)
		}
		if c.Data.Dataset != "" {
			*datasets = append(*datasets, c.Data.Dataset)
		}
		if c.Data.Fingerprint != "" {
			*fingerprints = append(*fingerprints, c.Data.Fingerprint)
		}
	}
	if c.Destination != nil {
		*groups = append(*groups, c.Destination.Groups...)
	}
}

// enabledPoliciesUsing names the enabled policies whose current rule matches on
// the given dataset or fingerprint (one of the two is set). Deleting what they
// match on would leave them shipping to every agent and never firing.
func (s *Server) enabledPoliciesUsing(ctx context.Context, tenantID uuid.UUID, dataset, fingerprint string) ([]string, error) {
	enabled, err := s.db.EnabledPolicies(ctx, tenantID)
	if err != nil {
		return nil, fmt.Errorf("list enabled policies: %w", err)
	}
	var names []string
	for _, p := range enabled {
		var doc policy.PolicyDocument
		if err := json.Unmarshal(p.Document, &doc); err != nil {
			return nil, fmt.Errorf("policy %s: %w", p.ID, err)
		}
		var detectors, datasets, fingerprints, groups []string
		collectReferences(doc.Match, &detectors, &datasets, &fingerprints, &groups)
		if (dataset != "" && slices.Contains(datasets, dataset)) ||
			(fingerprint != "" && slices.Contains(fingerprints, fingerprint)) {
			names = append(names, p.Name)
		}
	}
	return names, nil
}

// inUseMessage is the 409 for deleting something an enabled policy needs.
func inUseMessage(kind, name string, policies []string) string {
	quoted := make([]string, len(policies))
	for i, p := range policies {
		quoted[i] = strconv.Quote(p)
	}
	return fmt.Sprintf("%s %q is used by the enabled %s %s; disable or edit %s first, "+
		"or the rule would ship to every agent and never fire",
		kind, name, pluralWord(len(policies), "policy", "policies"), strings.Join(quoted, ", "),
		pluralWord(len(policies), "it", "them"))
}

// nameTakenMessage is the 409 for a create or rename onto a taken name.
func nameTakenMessage(name string) string {
	return fmt.Sprintf("a policy named %q already exists; choose a different name", strings.TrimSpace(name))
}

// confidenceReachable refuses a data condition whose min_confidence the
// detector can never report. Found end to end: a rule written in the editor
// on ABHA numbers carried a 0.8 minimum, an ABHA match scores 0.7, and the
// rule shipped, looked enabled and never fired.
func (s *Server) confidenceReachable(c policy.Condition) error {
	for _, sub := range c.All {
		if err := s.confidenceReachable(sub); err != nil {
			return err
		}
	}
	for _, sub := range c.Any {
		if err := s.confidenceReachable(sub); err != nil {
			return err
		}
	}
	if c.Not != nil {
		if err := s.confidenceReachable(*c.Not); err != nil {
			return err
		}
	}
	if c.Data == nil || c.Data.Detector == "" || c.Data.MinConfidence <= 0 {
		return nil
	}
	ceiling, ok := s.content.ConfidenceCeilings[c.Data.Detector]
	if !ok || c.Data.MinConfidence <= ceiling+1e-9 {
		return nil
	}
	return unresolvedReference{fmt.Sprintf("data.min_confidence: %q can score at most %.2f, so a "+
		"minimum of %.2f means the rule could never fire; leave it unset to use the detector's own "+
		"threshold", c.Data.Detector, ceiling, c.Data.MinConfidence)}
}
