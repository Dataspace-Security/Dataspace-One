package bundle

import (
	"context"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/google/uuid"
)

// groupsFor compiles the destination groups the policy set references, in the
// form the bundle carries them, and expands them into the policies in place so
// the endpoint evaluates the concrete selectors it has always known how to
// match.
//
// Pruned the way datasets are: only the groups some enabled policy names go
// in, because the bundle is capped and a list no rule reads is pure weight.
// The expansion is done on the compiled policies before they are signed, so a
// device that predates groups and does not know the map sees exactly the
// selector it would have had if the author had written the domains by hand.
func (s *Service) groupsFor(ctx context.Context, tenantID uuid.UUID, compiled []policy.Policy) (map[string]policy.DestinationGroupSpec, error) {
	names := referencedGroups(compiled)
	if len(names) == 0 {
		return nil, nil
	}
	specs, err := s.db.GroupSlugSpecs(ctx, tenantID, names)
	if err != nil {
		return nil, err
	}
	if len(specs) == 0 {
		return nil, nil
	}
	// The policies are values, not pointers: copy each document, expand the
	// references out of it, and put the expanded match back. A device that
	// predates groups evaluates the expanded selector and the group map is
	// simply unused weight, the same shape as Datasets for a rule that
	// names no dataset.
	for i := range compiled {
		doc := policy.PolicyDocument{
			Match:      compiled[i].Match,
			Action:     compiled[i].Action,
			Exceptions: compiled[i].Exceptions,
		}
		policy.ExpandDestinationGroups(&doc, specs)
		compiled[i].Match = doc.Match
	}
	return specs, nil
}

// referencedGroups walks the compiled policies for group slugs the way
// datasetsFor's referencedDatasets walks for dataset names.
func referencedGroups(policies []policy.Policy) []string {
	seen := map[string]bool{}
	var order []string
	for _, p := range policies {
		for _, g := range policy.ReferencedDestinationGroups(p.Match) {
			if !seen[g] {
				seen[g] = true
				order = append(order, g)
			}
		}
	}
	return order
}
