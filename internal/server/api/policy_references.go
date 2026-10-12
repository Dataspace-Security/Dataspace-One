package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/dataspace-security/dlp/internal/policy"
	"github.com/dataspace-security/dlp/internal/server/store"
	"github.com/google/uuid"
)

// unresolvedReference is an author's mistake: a name in the rule that this
// tenant does not have. Kept apart from a lookup failure so a database blip is
// a 500 and a retry, never a 400 telling someone their dataset does not exist.
type unresolvedReference struct{ msg string }

func (e unresolvedReference) Error() string { return e.msg }

// referencesResolve refuses a rule that names a detector, dataset or
// fingerprint this tenant does not have.
//
// Each of those compiles, signs, ships to every agent and never fires: a
// detector id the engine does not know matches nothing, and a dataset or
// fingerprint with no index behind it has nothing to match against. The rule
// sits on the Policies page looking enabled, and the only symptom is an
// incident that never opens. conditionNamesKnownVocabulary closes the same gap
// for channels and destination kinds, which are fixed; these depend on what
// this deployment loaded and what this tenant uploaded, so they need the server.
func (s *Server) referencesResolve(ctx context.Context, tenantID uuid.UUID, match policy.Condition) error {
	var detectors, datasets, fingerprints []string
	collectReferences(match, &detectors, &datasets, &fingerprints)

	// An empty list means the server was built without one (some tests), not
	// that no detector exists; checking against it would refuse everything.
	if known := s.content.Detectors; len(known) > 0 {
		for _, id := range detectors {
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
	s.fail(w, r, err)
}

// collectReferences walks a condition the way the evaluator does, so a name
// buried under an any or a not is found the same as one at the top.
func collectReferences(c policy.Condition, detectors, datasets, fingerprints *[]string) {
	for _, sub := range c.All {
		collectReferences(sub, detectors, datasets, fingerprints)
	}
	for _, sub := range c.Any {
		collectReferences(sub, detectors, datasets, fingerprints)
	}
	if c.Not != nil {
		collectReferences(*c.Not, detectors, datasets, fingerprints)
	}
	if c.Data == nil {
		return
	}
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

// nameTakenMessage is the 409 for a create or rename onto a taken name.
func nameTakenMessage(name string) string {
	return fmt.Sprintf("a policy named %q already exists; choose a different name", strings.TrimSpace(name))
}
