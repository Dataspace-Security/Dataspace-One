package policy

import "slices"

// ExpandDestinationGroups substitutes a policy's named destination groups
// with the concrete selectors the groups carry, in place.
//
// A policy is written against a group by name, so the group can be maintained
// in one place and every rule that names it stays correct; but the endpoint
// evaluates a plain destination selector, not a group reference. Expansion
// is the step between the two, run at bundle compile time so the rule that
// reaches a device is the ordinary one the evaluator knows how to match.
//
// Each named group's domains and kinds are added to the selector beside its
// own, unioning with whatever the author also named directly. A group that
// is not in the map is dropped: a deleted group leaves nothing for the rule
// to match on through it, the same fail-open stance a deleted dataset takes,
// and the manifest's hash is what tells a reviewer the group changed.
//
// The result is the same document with the groups' contents inlined, so a
// device that predates groups -- and that never sees the map -- behaves
// identically to one that has them.
func ExpandDestinationGroups(doc *PolicyDocument, groups map[string]DestinationGroupSpec) {
	ExpandDestinationInCondition(&doc.Match, groups)
}

// ExpandDestinationInCondition inlines group references in one condition
// tree. The simulator expands a candidate rule the same way the bundle
// service expands the stored set, so a replay answers for the document the
// author typed -- group names included -- rather than for a document whose
// references would expand to nothing.
func ExpandDestinationInCondition(c *Condition, groups map[string]DestinationGroupSpec) {
	if len(groups) == 0 {
		return
	}
	expandConditionGroups(c, groups)
}

// expandConditionGroups inlines group references throughout a condition tree.
// A destination selector sits only in a condition leaf -- exceptions carry
// subject and device, never a destination -- so the tree walk is all there is.
func expandConditionGroups(c *Condition, groups map[string]DestinationGroupSpec) {
	if c.Destination != nil {
		inlineDestinationGroups(c.Destination, groups)
	}
	for i := range c.All {
		expandConditionGroups(&c.All[i], groups)
	}
	for i := range c.Any {
		expandConditionGroups(&c.Any[i], groups)
	}
	if c.Not != nil {
		expandConditionGroups(c.Not, groups)
	}
}

// inlineDestinationGroups unions the domains and kinds of every group named in
// the selector into it, and drops the names, which the endpoint cannot read.
func inlineDestinationGroups(sel *DestinationSel, groups map[string]DestinationGroupSpec) {
	for _, slug := range sel.Groups {
		spec, ok := groups[slug]
		if !ok {
			continue // a group that no longer matches nothing
		}
		sel.Domains = appendUnique(sel.Domains, spec.Domains...)
		if spec.Kind != "" {
			sel.Kinds = appendUnique(sel.Kinds, spec.Kind)
		}
	}
	sel.Groups = nil
}

// appendUnique appends the values that are not already in the list, in order.
func appendUnique(list []string, values ...string) []string {
	for _, v := range values {
		if v != "" && !slices.Contains(list, v) {
			list = append(list, v)
		}
	}
	return list
}

// ReferencedDestinationGroups walks a condition and lists the group slugs it
// names, for the server to fetch their compiled specs at bundle time.
func ReferencedDestinationGroups(c Condition) []string {
	seen := map[string]bool{}
	var order []string
	var visit func(cc Condition)
	visit = func(cc Condition) {
		if cc.Destination != nil {
			for _, g := range cc.Destination.Groups {
				if !seen[g] {
					seen[g] = true
					order = append(order, g)
				}
			}
		}
		for _, sub := range cc.All {
			visit(sub)
		}
		for _, sub := range cc.Any {
			visit(sub)
		}
		if cc.Not != nil {
			visit(*cc.Not)
		}
	}
	visit(c)
	return order
}
