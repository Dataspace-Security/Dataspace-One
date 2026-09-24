package ingest

import "strings"

// PrivilegedUsers matches an actor identity against a tenant's configured
// list of privileged users.
//
// It exists so that risk.Input.PrivilegedUser can be set at all. That field
// has been declared since the scorer was written and nothing ever filled
// it, because the server had no notion of which actor held elevated rights
// for any given tenant -- so the factor was documented, weighted, and
// unreachable, the same shape WorkingHours' own doc comment describes for
// OffHours before it shipped.
//
// Matching is a case-insensitive exact match against the whole
// store.IncomingEvent.ActorUser string, not a fuzzy or domain-aware one: an
// admin lists the identifier in the same form an endpoint actually reports
// it (visible on the Events or My Activity page), and "priya",
// "priya@bank.example", and "BANK\priya" are three distinct identifiers to
// this matcher, not variations of one. A guess at cross-format equivalence
// (stripping a domain, say) risks matching the wrong person at a
// multi-domain tenant who happens to share a local part; an admin who lists
// the exact string an endpoint sends does not have that problem, at the
// cost of needing to list every form one person's devices actually report.
type PrivilegedUsers struct {
	identifiers map[string]bool
}

// NewPrivilegedUsers builds a matcher from a tenant's configured list.
func NewPrivilegedUsers(identifiers []string) PrivilegedUsers {
	set := make(map[string]bool, len(identifiers))
	for _, id := range identifiers {
		if id = strings.ToLower(strings.TrimSpace(id)); id != "" {
			set[id] = true
		}
	}
	return PrivilegedUsers{identifiers: set}
}

// Matches reports whether actor names a configured privileged identifier.
//
// A zero-valued PrivilegedUsers matches nothing, the same failure mode
// WorkingHours chooses for its own zero value: a tenant whose configuration
// did not load must not have every event silently gain points, because
// nothing about that would look wrong in the console.
func (p PrivilegedUsers) Matches(actor string) bool {
	if len(p.identifiers) == 0 {
		return false
	}
	return p.identifiers[strings.ToLower(strings.TrimSpace(actor))]
}
