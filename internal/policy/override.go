package policy

import (
	"sort"
	"strings"
	"time"
)

// Override is a time-boxed tightening of one policy, decided by the control
// plane and carried inside the signed bundle (Bundle.Overrides).
//
// Two features produce them (internal/server/adaptive): a watchlist, which
// holds a device group under a stricter verdict for chosen policies until a
// date, and stricter-on-repeat, which blocks one rule for one user for a day
// once their justified overrides of it reach the tenant's threshold. Neither
// collects anything: a watch is configuration, and a repeat count is read from
// events the endpoint already reported.
//
// An override can only ever make a verdict stricter. Evaluate takes the
// stricter of the policy's own verdict and the override's, so an override
// naming a weaker verdict than its policy is inert rather than a loosening,
// whatever the server put in it. It changes nothing but the verdict (and, when
// the new verdict stops or asks the user, that the user is told) -- not
// evidence capture, not the incident setting -- so it never makes a policy
// collect more than it already did.
//
// Expires is the whole lifetime. The endpoint checks it against its own clock
// on every decision, so a device that never hears from the server again still
// lets the override lapse on time: offline, the endpoint enforces exactly what
// the server decided and for exactly as long.
type Override struct {
	// ID names the watch or escalation that produced the override, so the
	// console and an investigator can point at the same thing.
	ID string `json:"id"`
	// Kind is OverrideWatchlist or OverrideRepeat; informational on the
	// endpoint.
	Kind     string  `json:"kind"`
	PolicyID string  `json:"policy_id"`
	Verdict  Verdict `json:"verdict"`
	// Users limits the override to these user refs, exactly as events record
	// them (Input.User). Empty means every user.
	Users []string `json:"users,omitempty"`
	// Devices limits the override to these device ids. Empty means every
	// device that holds the bundle -- which, for a bundle compiled for a
	// device group, is that group.
	Devices []string  `json:"devices,omitempty"`
	Expires time.Time `json:"expires"`
}

// Override kinds.
const (
	OverrideWatchlist = "watchlist"
	OverrideRepeat    = "repeat"
)

// ActiveAt reports whether the override is still in force at t. A zero
// Expires is never active: an override without an end would be a policy
// change, and that goes through the policy editor.
func (o Override) ActiveAt(t time.Time) bool {
	return !o.Expires.IsZero() && t.Before(o.Expires)
}

// appliesTo reports whether the override covers this decision's subject and
// device at its time, ignoring which policy it names.
func (o Override) appliesTo(in Input) bool {
	if !o.ActiveAt(in.At) {
		return false
	}
	if len(o.Users) > 0 && !containsFold(o.Users, in.User) {
		return false
	}
	if len(o.Devices) > 0 && !containsFold(o.Devices, in.DeviceID) {
		return false
	}
	return true
}

// Stricter returns whichever of two verdicts is more restrictive, keeping a
// when they rank the same. It is how an override reaches a verdict, which is
// what makes "an override can only tighten" structural.
func Stricter(a, b Verdict) Verdict {
	if verdictRank(b) > verdictRank(a) {
		return b
	}
	return a
}

// knownVerdict reports whether v is one of the verdicts above. An override
// carrying anything else is ignored: verdictRank ranks an unknown string as
// log, which would otherwise let a typo replace an allow rule's verdict with
// a string no enforcer understands.
func knownVerdict(v Verdict) bool {
	switch v {
	case Allow, Log, Warn, Justify, Approve, Block, Quarantine, Encrypt:
		return true
	}
	return false
}

// IsStricter reports whether v is strictly more restrictive than than.
func IsStricter(v, than Verdict) bool { return verdictRank(v) > verdictRank(than) }

// withOverrides folds every override that applies to in into the verdicts of
// policies. policies is Evaluate's own copy, so it is changed in place.
//
// A policy that is still being proven (Stage simulate or notify) is left
// alone: a stage exists so a rule meets the fleet gradually, and an override
// that turned a simulated rule into a block would skip the trial it is in.
func withOverrides(b *Bundle, policies []Policy, in Input) []Policy {
	if len(b.Overrides) == 0 {
		return policies
	}
	for _, o := range b.Overrides {
		if o.PolicyID == "" || !knownVerdict(o.Verdict) || !o.appliesTo(in) {
			continue
		}
		for i := range policies {
			p := &policies[i]
			if p.ID != o.PolicyID || p.Stage != "" {
				continue
			}
			v := Stricter(p.Action.Verdict, o.Verdict)
			if v == p.Action.Verdict {
				continue
			}
			p.Action.Verdict = v
			// A verdict that now stops or asks the user must say so; a
			// silent block reads as a broken machine.
			if v.Blocks() || v.NeedsUser() {
				p.Action.NotifyUser = true
				if p.Action.Message == "" {
					p.Action.Message = "Your organisation has made the \"" + p.Name +
						"\" policy stricter for now."
				}
			}
		}
	}
	return policies
}

// OverrideEpoch names the set of overrides in force for this subject and
// device at in.At, or "" when there are none.
//
// For a verdict cache: a decision taken while an override applied must not be
// served after it has lapsed, and the bundle version does not change when an
// override expires on the endpoint's own clock. Keying on the epoch makes the
// lapse a cache miss.
func (b *Bundle) OverrideEpoch(in Input) string {
	if b == nil || len(b.Overrides) == 0 {
		return ""
	}
	var ids []string
	for _, o := range b.Overrides {
		if o.appliesTo(in) {
			ids = append(ids, o.ID+"/"+o.PolicyID)
		}
	}
	sort.Strings(ids)
	return strings.Join(ids, ",")
}
