package bundle

import (
	"context"

	"github.com/dataspace-security/dssone/internal/edm"
	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/google/uuid"
)

// DatasetSource supplies exact-match indexes at compile time.
//
// An interface rather than a concrete dependency so that the bundle service
// does not have to know how a salt is unsealed, and so a tenant with no
// datasets can be served by a nil source with no branching at the call site.
type DatasetSource interface {
	Indexes(ctx context.Context, tenantID uuid.UUID, names []string) ([]edm.Index, error)
}

// datasetsFor loads the indexes this policy set actually references.
//
// Pruned, not "all of them". The bundle is capped at 5 MB and an index is a
// megabyte; shipping one the policies never name would be the most expensive
// thing in the payload and would buy nothing. It also means deleting a policy
// shrinks what every endpoint downloads, which is the behaviour an admin
// expects.
func (s *Service) datasetsFor(ctx context.Context, tenantID uuid.UUID, policies []policy.Policy) ([]edm.Index, error) {
	if s.datasets == nil {
		return nil, nil
	}
	names := referencedDatasets(policies)
	if len(names) == 0 {
		return nil, nil
	}
	return s.datasets.Indexes(ctx, tenantID, names)
}

// referencedDatasets walks the condition trees for dataset names.
func referencedDatasets(policies []policy.Policy) []string {
	seen := map[string]bool{}
	var order []string

	var visit func(c policy.Condition)
	visit = func(c policy.Condition) {
		if c.Data != nil && c.Data.Dataset != "" && !seen[c.Data.Dataset] {
			seen[c.Data.Dataset] = true
			order = append(order, c.Data.Dataset)
		}
		for _, sub := range c.All {
			visit(sub)
		}
		for _, sub := range c.Any {
			visit(sub)
		}
		if c.Not != nil {
			visit(*c.Not)
		}
	}
	for _, p := range policies {
		visit(p.Match)
	}
	return order
}

// droppedDatasetNames are the datasets a policy names that this publish
// did not load. The condition then cannot match, and the publish says so
// instead of shipping a bundle that looks complete.
func droppedDatasetNames(policies []policy.Policy, indexes []edm.Index) []string {
	have := map[string]bool{}
	for _, ix := range indexes {
		have[ix.Dataset] = true
	}
	var missing []string
	for _, name := range referencedDatasets(policies) {
		if !have[name] {
			missing = append(missing, name)
		}
	}
	return missing
}
