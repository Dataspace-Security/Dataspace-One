package policy

// Directory groups in a policy's subject (gap GA23).
//
// An endpoint reports the signed-in user, never the person's directory
// groups, so subject.groups cannot be evaluated where the rule runs. Like a
// device group (ExpandDeviceGroups) or a destination group, it is a server-side
// reference: the bundle compiler and the simulator replace each group id with
// the email addresses of the group's current members, and clears the
// reference. subject.users matches an address against the forms an endpoint
// actually reports -- the address itself, or DOMAIN\name where the workspace
// mapped DOMAIN to the address's verified domain; never a bare login
// (IdentityMatches) -- and the console counts the members no device has
// reported under a matching form (store.DirectoryGroup.Unmatched). Membership
// is read at compile time, so a person who joins the group is covered from the
// next publish. A group that was removed or is empty contributes nobody, so a
// subject that named only it matches no one: the same fail-open stance a
// deleted device or destination group takes. Under a "not" -- an exclusion --
// that means it excludes no one.

// ReferencedDirectoryGroups lists the directory group ids a policy's match
// names in a subject.
//
// The match only, never an exception: an exception whose subject expanded to
// nobody would read as "no subject" beside a device selector and suppress
// the policy for every person on those devices (suppressedBy). Left
// unexpanded, an exception naming a group matches no endpoint and suppresses
// nothing, which errs toward enforcing. Exclusions are written in the match,
// as a "not", where an empty group excludes no one.
func ReferencedDirectoryGroups(p Policy) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s *Subject) {
		if s == nil {
			return
		}
		for _, g := range s.Groups {
			if !seen[g] {
				seen[g] = true
				out = append(out, g)
			}
		}
	}
	walkConditions(&p.Match, func(c *Condition) { add(c.Subject) })
	return out
}

// ReferencedDirectoryGroupsIn is ReferencedDirectoryGroups for a bare
// condition.
func ReferencedDirectoryGroupsIn(c Condition) []string {
	return ReferencedDirectoryGroups(Policy{Match: c})
}

// ExpandDirectoryGroups replaces each directory group reference in a policy's
// subjects with the group's members, in place.
func ExpandDirectoryGroups(p *Policy, members map[string][]string) {
	expand := func(s *Subject) {
		if s == nil || len(s.Groups) == 0 {
			return
		}
		for _, g := range s.Groups {
			s.Users = appendUnique(s.Users, members[g]...)
		}
		s.Groups = nil
	}
	walkConditions(&p.Match, func(c *Condition) { expand(c.Subject) })
}
