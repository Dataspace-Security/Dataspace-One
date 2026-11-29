package policy

import (
	"sort"
	"strings"
	"time"
)

// Grant is an approved, time-boxed exception to one policy on one device: a
// person asked from the block prompt and an approver said yes, or an
// administrator read them an offline code.
//
// It is the opposite of an Override. An override only ever tightens and so
// can ride in the group's signed bundle; a grant loosens, so it is scoped to
// the one device (and the one person, when the request named one) it was
// approved for, and reaches that device in its own signed document
// (protocol.ExceptionGrants) or as a code only that device can verify
// (internal/exceptioncode). The evaluator treats it exactly as it treats an
// Exception written into the policy: it removes its own policy from the
// running for the operations it covers, and nothing else.
//
// Expires is the whole lifetime, checked against the endpoint's clock on
// every decision, so a device that never hears from the server again still
// lets the grant lapse on time.
type Grant struct {
	// ID names the grant in the decision's ExceptionTicket, so an event says
	// which approval or which code waived the policy.
	ID       string `json:"id"`
	PolicyID string `json:"policy_id"`
	// Users limits the grant to these user refs, as events record them.
	// Empty means anyone on the device.
	Users []string `json:"users,omitempty"`
	// Devices limits the grant to these device ids. A grant always names its
	// device; an empty list here covers nothing (see appliesTo).
	Devices []string `json:"devices"`
	// Domains narrows the grant to these destinations ("*.example.com"
	// allowed). Empty means any destination.
	Domains []string `json:"domains,omitempty"`
	// Channels narrows the grant to these channels (Input.Channel, e.g.
	// "ai_prompt"). Empty means any channel. A single-use grant carries the
	// channel of the request it was approved for, so a paste on the same
	// page cannot use up the "approve once" a person asked for a prompt.
	Channels []string `json:"channels,omitempty"`
	// Operations narrows the grant to these operations (Input.Operation,
	// e.g. upload); empty means any. A single-use grant carries the one its
	// request was filed for, so a paste does not spend an upload's grant.
	Operations []string  `json:"operations,omitempty"`
	Expires    time.Time `json:"expires"`
	// Once marks a single-use grant. The evaluator treats it like any other
	// and lists it in Decision.GrantsUsed when it loosened a decision; the
	// agent claims it for that one decision and stops offering it once the
	// operation it allowed went ahead (internal/agent/exceptions).
	Once bool `json:"once,omitempty"`
}

// ActiveAt reports whether the grant is still in force at t. A zero Expires
// is never active: an exception without an end is a policy change.
func (g Grant) ActiveAt(t time.Time) bool {
	return !g.Expires.IsZero() && t.Before(g.Expires)
}

// appliesTo reports whether the grant covers this decision, ignoring which
// policy it names. A grant that names no device covers nothing: unlike an
// override, which may only tighten and so can safely mean "everyone", a
// loosening with no scope is refused rather than read as fleet-wide.
// corporate is the organisation's own domains (the bundle's), which decide
// which recipients a domain restriction has to cover.
func (g Grant) appliesTo(in Input, corporate []string) bool {
	if !g.ActiveAt(in.At) || len(g.Devices) == 0 || !containsFold(g.Devices, in.DeviceID) {
		return false
	}
	if len(g.Users) > 0 && !containsFold(g.Users, in.User) {
		return false
	}
	if len(g.Channels) > 0 && !containsFold(g.Channels, string(in.Channel)) {
		return false
	}
	if len(g.Operations) > 0 && !containsFold(g.Operations, in.Operation) {
		return false
	}
	if len(g.Domains) > 0 {
		// A domain restriction on the grant must fully cover the
		// destination, not merely its first outside recipient. An email to
		// partner.example and yahoo.com with a grant for partner.example:
		// the yahoo recipient is outside and un-named, so the rule it waived
		// still applies to this message. Non-email destinations have no
		// recipients and are judged against the single Domain, as before.
		if !g.destinationCovered(in.Destination, corporate) {
			return false
		}
	}
	return true
}

// destinationCovered reports whether a grant's domain restriction covers this
// destination's whole outside footprint. corporate is the organisation's own
// domains: a recipient inside it is not what the (external-recipient) rule the
// grant waives cares about, so it needs no grant coverage. Every recipient
// outside the organisation must match one of g.Domains; one that does not is
// the reason the rule is not waived. corporate empty means nothing is known
// to be inside, so every recipient must be named by the grant.
func (g Grant) destinationCovered(d Destination, corporate []string) bool {
	if len(g.Domains) == 0 {
		return true
	}
	if len(d.Recipients) == 0 {
		for _, pat := range g.Domains {
			if domainMatch(pat, d.Domain) {
				return true
			}
		}
		return false
	}
	for _, r := range d.Recipients {
		inside := false
		for _, c := range corporate {
			if accountDomainMatch(c, r) {
				inside = true
				break
			}
		}
		if inside {
			continue
		}
		covered := false
		for _, pat := range g.Domains {
			if domainMatch(pat, r) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// grantFor returns the grant that waives policy p for in: the first
// time-boxed one, else the first single-use one. A time box that already
// covers the decision is used ahead of an "approve once", so the single use
// is not spent on something that was allowed anyway.
func (b *Bundle) grantFor(p Policy, in Input) (Grant, bool) {
	if b == nil {
		return Grant{}, false
	}
	var once *Grant
	for i, g := range b.Grants {
		if g.PolicyID != "" && g.PolicyID == p.ID && g.appliesTo(in, b.CorporateDomains) {
			if !g.Once {
				return g, true
			}
			if once == nil {
				once = &b.Grants[i]
			}
		}
	}
	if once != nil {
		return *once, true
	}
	return Grant{}, false
}

// WithoutGrants returns a shallow copy of b without the grants ids names.
// The agent uses it to decide again when a single-use grant it evaluated
// with was claimed by another decision in flight.
func (b *Bundle) WithoutGrants(ids []string) *Bundle {
	if b == nil || len(ids) == 0 || len(b.Grants) == 0 {
		return b
	}
	out := *b
	out.Grants = nil
	for _, g := range b.Grants {
		drop := false
		for _, id := range ids {
			if g.ID == id {
				drop = true
				break
			}
		}
		if !drop {
			out.Grants = append(out.Grants, g)
		}
	}
	return &out
}

// GrantEpoch names the grants in force for this decision at in.At, or "" when
// there are none. For a verdict cache, like OverrideEpoch: a decision taken
// while a grant applied must not be served after it lapses or is revoked,
// and neither changes the bundle version.
func (b *Bundle) GrantEpoch(in Input) string {
	if b == nil || len(b.Grants) == 0 {
		return ""
	}
	var ids []string
	for _, g := range b.Grants {
		if g.appliesTo(in, b.CorporateDomains) {
			ids = append(ids, g.ID+"/"+g.PolicyID)
		}
	}
	sort.Strings(ids)
	return strings.Join(ids, ",")
}

// WithGrants returns a shallow copy of b carrying grants. The policies and
// everything else are shared with b, which is not changed: the agent holds
// one verified bundle and lays the device's grants over it per decision.
func (b *Bundle) WithGrants(grants []Grant) *Bundle {
	if b == nil || len(grants) == 0 {
		return b
	}
	out := *b
	out.Grants = grants
	return &out
}
