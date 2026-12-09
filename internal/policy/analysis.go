package policy

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// Conflict and shadow detection (PRD 3.1).
//
// The evaluator applies the strictest verdict among every matching policy,
// ties going to the lower order (Evaluate). So a rule can be dead on arrival:
// another rule matches everything it matches and always wins, and it never
// decides anything. An administrator writing an allow that is meant to carve
// out of a block is the common case -- strictest-wins means the block still
// decides, and the carve-out has to be an exception. Two rules with the same
// scope and different verdicts are the other case: the author almost
// certainly meant one of them.
//
// Analyze reports both as findings. They are warnings, never refusals: a
// shadowed rule can still open an incident, and a rule shadowed today may be
// meant for when the other is switched off.
//
// The scope comparison is syntactic and conservative (implies): it reports a
// rule as covered only when that can be shown from the conditions as
// written. It never reports a rule that can fire as one that cannot; it can
// miss a covered rule written in a different shape.

// Finding kinds.
const (
	FindingShadowed      = "shadowed"
	FindingContradictory = "contradictory"
)

// Finding is one warning about a policy in a set.
type Finding struct {
	Kind       string `json:"kind"`
	PolicyID   string `json:"policy_id"`
	PolicyName string `json:"policy_name"`
	OtherID    string `json:"other_id"`
	OtherName  string `json:"other_name"`
	Message    string `json:"message"`
}

// Analyze reports shadowed and contradictory policies among the enabled ones.
// Pass the policies as compiled (verdicts after their stage), in any order.
func Analyze(policies []Policy) []Finding {
	var on []Policy
	for _, p := range policies {
		if p.Enabled {
			on = append(on, p)
		}
	}
	sort.SliceStable(on, func(i, j int) bool {
		if on[i].Order != on[j].Order {
			return on[i].Order < on[j].Order
		}
		return on[i].ID < on[j].ID
	})
	var out []Finding
	reported := map[string]bool{}
	for bi := range on {
		b := on[bi]
		for ai := range on {
			if ai == bi {
				continue
			}
			a := on[ai]
			if !implies(b.Match, a.Match) || !sameOrWiderSchedule(a, b) {
				continue
			}
			same := implies(a.Match, b.Match) && sameSchedule(a, b)
			if same && a.Action.Verdict != b.Action.Verdict {
				key := pairKey(a.ID, b.ID)
				if reported[key] {
					continue
				}
				reported[key] = true
				winner, loser := a, b
				if !beats(a, ai, b, bi) {
					winner, loser = b, a
				}
				if len(winner.Exceptions) > 0 {
					// The loser decides for whoever the exceptions take
					// out: "block, but warn the excepted people" is a
					// deliberate pair, not a contradiction.
					continue
				}
				out = append(out, Finding{
					Kind: FindingContradictory, PolicyID: loser.ID, PolicyName: loser.Name,
					OtherID: winner.ID, OtherName: winner.Name,
					Message: fmt.Sprintf("%q and %q apply to exactly the same operations but say different things "+
						"(%s and %s). Only %q decides; merge them or narrow one.",
						loser.Name, winner.Name, loser.Action.Verdict, winner.Action.Verdict, winner.Name),
				})
				continue
			}
			if len(a.Exceptions) > 0 || !beats(a, ai, b, bi) {
				// An exception can take a out of the running for some
				// operations, which b would then decide.
				continue
			}
			if reported["s:"+b.ID] {
				continue
			}
			reported["s:"+b.ID] = true
			why := "is stricter"
			if verdictRank(a.Action.Verdict) == verdictRank(b.Action.Verdict) {
				why = "is as strict and comes first"
			}
			msg := fmt.Sprintf("%q can never decide: %q matches everything it matches and %s (%s against %s).",
				b.Name, a.Name, why, a.Action.Verdict, b.Action.Verdict)
			if b.Action.Verdict == Allow || verdictRank(b.Action.Verdict) < verdictRank(a.Action.Verdict) {
				msg += " An allow cannot carve out of a stricter rule; add an exception to that rule instead."
			}
			out = append(out, Finding{
				Kind: FindingShadowed, PolicyID: b.ID, PolicyName: b.Name,
				OtherID: a.ID, OtherName: a.Name, Message: msg,
			})
			break
		}
	}
	return out
}

func pairKey(a, b string) string {
	if a > b {
		a, b = b, a
	}
	return "c:" + a + "|" + b
}

// beats reports whether a decides over b when both match: stricter, or as
// strict and first in order (ai < bi in the sorted list).
func beats(a Policy, ai int, b Policy, bi int) bool {
	ra, rb := verdictRank(a.Action.Verdict), verdictRank(b.Action.Verdict)
	return ra > rb || (ra == rb && ai < bi)
}

// sameOrWiderSchedule: a is in force at least whenever b is.
func sameOrWiderSchedule(a, b Policy) bool {
	if a.ActiveFrom != nil && (b.ActiveFrom == nil || b.ActiveFrom.Before(*a.ActiveFrom)) {
		return false
	}
	if a.ActiveUntil != nil && (b.ActiveUntil == nil || b.ActiveUntil.After(*a.ActiveUntil)) {
		return false
	}
	return true
}

func sameSchedule(a, b Policy) bool {
	return sameOrWiderSchedule(a, b) && sameOrWiderSchedule(b, a)
}

// implies reports whether every operation y matches is one x matches, as far
// as can be shown from the conditions as written.
func implies(y, x Condition) bool {
	if conditionEmpty(x) || conditionEmpty(y) {
		return false
	}
	switch {
	case len(x.All) > 0:
		for _, xi := range x.All {
			if !implies(y, xi) {
				return false
			}
		}
		return true
	case len(y.Any) > 0:
		for _, yi := range y.Any {
			if !implies(yi, x) {
				return false
			}
		}
		return true
	case len(y.All) > 0:
		for _, yi := range y.All {
			if implies(yi, x) {
				return true
			}
		}
		return false
	case len(x.Any) > 0:
		for _, xi := range x.Any {
			if implies(y, xi) {
				return true
			}
		}
		return false
	}
	return leafImplies(y, x)
}

func conditionEmpty(c Condition) bool {
	b, _ := json.Marshal(c)
	return string(b) == "{}"
}

// leafImplies compares two single-field nodes.
func leafImplies(y, x Condition) bool {
	switch {
	case x.Not != nil && y.Not != nil:
		// not B within not A when A within B.
		return implies(*x.Not, *y.Not)
	case len(x.Channel) > 0 && len(y.Channel) > 0:
		for _, ch := range y.Channel {
			found := false
			for _, have := range x.Channel {
				if have == ch {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	case len(x.Operation) > 0 && len(y.Operation) > 0:
		return subsetFold(y.Operation, x.Operation)
	case x.Subject != nil && y.Subject != nil:
		return subsetFold(y.Subject.Users, x.Subject.Users) &&
			subsetFold(y.Subject.Groups, x.Subject.Groups) &&
			subsetFold(y.Subject.Departments, x.Subject.Departments)
	case x.Device != nil && y.Device != nil:
		return subsetFold(y.Device.IDs, x.Device.IDs) && subsetFold(y.Device.Tags, x.Device.Tags) &&
			subsetFold(y.Device.OS, x.Device.OS) && subsetFold(y.Device.Groups, x.Device.Groups)
	case x.Data != nil && y.Data != nil && x.Data.Detector != "" && y.Data.Detector != "" &&
		onlyDetector(*x.Data) && onlyDetector(*y.Data):
		// The same detector at a lower bar matches whatever a higher bar does.
		return strings.EqualFold(x.Data.Detector, y.Data.Detector) &&
			max(x.Data.MinCount, 1) <= max(y.Data.MinCount, 1) &&
			x.Data.MinConfidence <= y.Data.MinConfidence
	case x.Risk != nil && y.Risk != nil:
		return RiskBandRank(x.Risk.MinBand) > 0 && RiskBandRank(x.Risk.MinBand) <= RiskBandRank(y.Risk.MinBand)
	}
	xb, err1 := json.Marshal(x)
	yb, err2 := json.Marshal(y)
	return err1 == nil && err2 == nil && string(xb) == string(yb)
}

func onlyDetector(d DataCondition) bool {
	return d.Label == "" && d.Dataset == "" && d.Fingerprint == "" && len(d.SourceDomains) == 0
}

// subsetFold: every entry of sub is in super, case-insensitively.
func subsetFold(sub, super []string) bool {
	for _, s := range sub {
		if !containsFold(super, s) {
			return false
		}
	}
	return true
}
