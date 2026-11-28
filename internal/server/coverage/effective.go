package coverage

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/policy"
	"github.com/dataspace-security/dssone/internal/server/bundle"
)

// What applies here: the rules a device actually runs, read from the manifest
// of the bundle it runs, and for each one whether it can fire on that device
// and why.
//
// A device does not run "the policies": it runs one signed bundle, chosen by
// its scope (its device group's, or the tenant-wide one when the group has
// none) and held back by its rollout ring. Inside that bundle a rule can still
// be narrowed to particular machines, operating systems or users, or carved
// out by a time-bounded exception. The console used to answer none of this:
// an administrator could see a policy list and a bundle version and had to
// work out the rest.
//
// The answer is static. It reads the compiled rules, not anything a person did
// on the machine: "applies" means "would be evaluated here", never "fired".

// Applicability of one rule to one target.
const (
	// AppliesYes: the rule is evaluated for every operation on this target
	// that matches its channel and data conditions.
	AppliesYes = "yes"
	// AppliesConditional: the rule is narrowed by something only known at the
	// time of an operation -- who is signed in, typically -- or by a selector
	// inside an "any" or "not" that a static reading cannot settle.
	AppliesConditional = "conditional"
	// AppliesNo: the rule is in the bundle but cannot fire on this target -- it
	// names other machines, another OS, other people, or an exception covers
	// this target.
	AppliesNo = "no"
)

// AppliedPolicy is one rule as it stands on one target.
type AppliedPolicy struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Version  int    `json:"version"`
	Severity string `json:"severity,omitempty"`
	// Stage is simulate, notify or enforce.
	Stage string `json:"stage"`
	// Verdict is what the rule does now, after its stage; IntendedVerdict is
	// the rule's own verdict when the stage is holding it back.
	Verdict         string `json:"verdict"`
	IntendedVerdict string `json:"intended_verdict,omitempty"`
	// Channels the rule is limited to; empty means every channel.
	Channels []string `json:"channels"`
	// DataTypes is what the rule looks for: detector ids, labels, and the
	// tenant's own datasets and fingerprints by name.
	DataTypes []string `json:"data_types"`
	// Scope is why the rule reaches this target at all: "All devices" for the
	// tenant-wide bundle, or the device group's name.
	Scope string `json:"scope"`
	// Inherited is set when the target's group has no bundle of its own and
	// runs the tenant-wide one.
	Inherited bool   `json:"inherited,omitempty"`
	Applies   string `json:"applies"`
	// Reasons say, in a few words each, what narrows the rule on this target.
	Reasons []string `json:"reasons,omitempty"`
}

// Target is what a rule is being read against.
type Target struct {
	// Device, when set, is the machine. DeviceID and OS are what the
	// evaluator's device selectors compare.
	DeviceID string
	OS       string
	// Person, when set, is a member's sign-in name as the agent would report
	// it. Subject selectors compare it, case-insensitively.
	Person string
	// Scope and Inherited describe where the bundle came from.
	Scope     string
	Inherited bool
	At        time.Time
}

// Effective reads every policy in a manifest against a target. Rules that
// cannot fire on the target are kept, marked AppliesNo, because "why does this
// rule not apply here" is the question an administrator brings to this view
// as often as "what does".
func Effective(m bundle.Manifest, t Target) []AppliedPolicy {
	out := make([]AppliedPolicy, 0, len(m.Policies))
	for _, mp := range m.Policies {
		var p policy.Policy
		if err := json.Unmarshal(mp.Rule, &p); err != nil {
			// A manifest entry that does not decode is still in the bundle;
			// say so rather than drop it.
			out = append(out, AppliedPolicy{
				ID: mp.ID, Name: mp.Name, Version: mp.Version, Stage: string(policy.StageEnforce),
				Scope: t.Scope, Inherited: t.Inherited, Applies: AppliesConditional,
				Channels: []string{}, DataTypes: []string{},
				Reasons: []string{"its compiled rule could not be read"},
			})
			continue
		}
		out = append(out, read(p, mp, t))
	}
	sort.SliceStable(out, func(i, j int) bool {
		return appliesRank(out[i].Applies) < appliesRank(out[j].Applies)
	})
	return out
}

func appliesRank(a string) int {
	switch a {
	case AppliesYes:
		return 0
	case AppliesConditional:
		return 1
	}
	return 2
}

func read(p policy.Policy, mp bundle.ManifestPolicy, t Target) AppliedPolicy {
	a := AppliedPolicy{
		ID: mp.ID, Name: p.Name, Version: p.Version, Severity: p.Severity,
		Stage: string(p.Stage), Verdict: string(p.Action.Verdict),
		IntendedVerdict: string(p.IntendedVerdict),
		Scope:           t.Scope, Inherited: t.Inherited, Applies: AppliesYes,
		Channels: []string{}, DataTypes: []string{},
	}
	if a.Name == "" {
		a.Name = mp.Name
	}
	if a.Stage == "" {
		a.Stage = string(policy.StageEnforce)
	}

	var channels, data []string
	walk(p.Match, &channels, &data)
	a.Channels = dedupe(channels)
	a.DataTypes = dedupe(data)

	verdict := AppliesYes
	narrow := func(v string, reason string) {
		if appliesRank(v) > appliesRank(verdict) {
			verdict = v
		}
		a.Reasons = append(a.Reasons, reason)
	}

	// Selectors in a conjunctive position -- the top of the rule or inside an
	// "all" -- must hold for the rule to fire, so a static reading can settle
	// them. Anything under "any" or "not" is reported as conditional.
	for _, c := range conjuncts(p.Match) {
		if c.Device != nil {
			if t.DeviceID != "" {
				if !deviceSelected(*c.Device, t) {
					narrow(AppliesNo, describeDeviceSel(*c.Device))
				} else {
					a.Reasons = append(a.Reasons, describeDeviceSel(*c.Device)+", including this one")
				}
			} else {
				narrow(AppliesConditional, describeDeviceSel(*c.Device))
			}
		}
		if c.Subject != nil && !subjectEmpty(*c.Subject) {
			if t.Person != "" {
				if t.isPerson(c.Subject.Users) {
					a.Reasons = append(a.Reasons, "names this person")
				} else {
					narrow(AppliesNo, "limited to "+describeUsers(c.Subject.Users))
				}
			} else {
				narrow(AppliesConditional, "only when "+describeUsers(c.Subject.Users)+" is signed in")
			}
		}
	}
	if hasNestedSelector(p.Match) {
		narrow(AppliesConditional, "narrowed by a device or user selector inside an any/not")
	}

	at := t.At
	if at.IsZero() {
		at = time.Now()
	}
	for _, ex := range p.Exceptions {
		if ex.Expires != nil && !at.Before(*ex.Expires) {
			continue
		}
		until := ""
		if ex.Expires != nil {
			until = " until " + ex.Expires.UTC().Format("2 Jan 2006")
		}
		devEmpty := len(ex.Device.IDs) == 0 && len(ex.Device.Tags) == 0 && len(ex.Device.OS) == 0
		subjEmpty := subjectEmpty(ex.Subject)
		switch {
		case devEmpty && subjEmpty:
			continue
		case !devEmpty && t.DeviceID != "" && deviceSelected(ex.Device, t) && subjEmpty:
			narrow(AppliesNo, "an exception covers this device"+until)
		case !subjEmpty && t.Person != "" && t.isPerson(ex.Subject.Users) && devEmpty:
			narrow(AppliesNo, "an exception covers this person"+until)
		case !subjEmpty && t.DeviceID != "" && (devEmpty || deviceSelected(ex.Device, t)):
			narrow(AppliesConditional, "except for "+describeUsers(ex.Subject.Users)+until)
		case !devEmpty && t.Person != "":
			narrow(AppliesConditional, "except on "+strings.TrimPrefix(describeDeviceSel(ex.Device), "only on ")+until)
		}
	}

	a.Applies = verdict
	return a
}

// conjuncts flattens the conditions that must all hold.
func conjuncts(c policy.Condition) []policy.Condition {
	if len(c.All) > 0 {
		var out []policy.Condition
		for _, sub := range c.All {
			out = append(out, conjuncts(sub)...)
		}
		return out
	}
	return []policy.Condition{c}
}

// hasNestedSelector reports a device or subject selector under an any or a
// not, where whether it narrows the rule depends on the rest of the branch.
func hasNestedSelector(c policy.Condition) bool {
	for _, sub := range c.All {
		if hasNestedSelector(sub) {
			return true
		}
	}
	var under func(policy.Condition) bool
	under = func(c policy.Condition) bool {
		if c.Device != nil || (c.Subject != nil && !subjectEmpty(*c.Subject)) {
			return true
		}
		for _, s := range c.All {
			if under(s) {
				return true
			}
		}
		for _, s := range c.Any {
			if under(s) {
				return true
			}
		}
		return c.Not != nil && under(*c.Not)
	}
	for _, s := range c.Any {
		if under(s) {
			return true
		}
	}
	return c.Not != nil && under(*c.Not)
}

// walk collects channels and data types from anywhere in the rule: they
// describe what the rule is about, whichever branch names them.
func walk(c policy.Condition, channels, data *[]string) {
	for _, s := range c.All {
		walk(s, channels, data)
	}
	for _, s := range c.Any {
		walk(s, channels, data)
	}
	if c.Not != nil {
		// What a rule excludes is not what it is about.
		return
	}
	for _, ch := range c.Channel {
		*channels = append(*channels, string(ch))
	}
	if d := c.Data; d != nil {
		if d.Detector != "" {
			*data = append(*data, d.Detector)
		}
		if d.Label != "" {
			*data = append(*data, "label: "+d.Label)
		}
		if d.Dataset != "" {
			*data = append(*data, "dataset: "+d.Dataset)
		}
		if d.Fingerprint != "" {
			*data = append(*data, "document: "+d.Fingerprint)
		}
	}
}

// isPerson reports whether a selector's user list names the target person, by
// their full sign-in address or by its local part: an agent on a domain-joined
// machine reports "priya" or `BANK\priya` as often as "priya@bank.example", and
// a rule may be written either way.
func (t Target) isPerson(users []string) bool {
	if t.Person == "" {
		return false
	}
	if containsFold(users, t.Person) {
		return true
	}
	local, _, ok := strings.Cut(t.Person, "@")
	if !ok || local == "" {
		return false
	}
	for _, u := range users {
		if i := strings.LastIndexAny(u, `\/`); i >= 0 {
			u = u[i+1:]
		}
		if strings.EqualFold(u, local) {
			return true
		}
	}
	return false
}

func deviceSelected(sel policy.DeviceSel, t Target) bool {
	return containsFold(sel.IDs, t.DeviceID) || containsFold(sel.OS, t.OS)
}

func describeDeviceSel(sel policy.DeviceSel) string {
	var parts []string
	if len(sel.OS) > 0 {
		names := make([]string, len(sel.OS))
		for i, o := range sel.OS {
			names[i] = osName(o)
		}
		parts = append(parts, joinWords(names))
	}
	if n := len(sel.IDs); n > 0 {
		parts = append(parts, plural(n, "named device", "named devices"))
	}
	if len(parts) == 0 {
		return "only on tagged devices"
	}
	return "only on " + strings.Join(parts, " or ")
}

func osName(o string) string {
	switch strings.ToLower(o) {
	case OSWindows:
		return "Windows"
	case OSMac:
		return "macOS"
	case OSLinux:
		return "Linux"
	}
	return o
}

func describeUsers(users []string) string {
	switch len(users) {
	case 0:
		return "certain people"
	case 1, 2:
		return joinWords(users)
	}
	return fmt.Sprintf("%s and %d others", users[0], len(users)-1)
}

func subjectEmpty(s policy.Subject) bool {
	return len(s.Users) == 0 && len(s.Groups) == 0 && len(s.Departments) == 0
}

func containsFold(list []string, v string) bool {
	if v == "" {
		return false
	}
	for _, s := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// NamesPerson reports whether a rule's subject selectors -- anywhere in it --
// name this person. The member view lists these first: they follow the person
// to whichever device they sign in on.
func NamesPerson(a AppliedPolicy) bool {
	for _, r := range a.Reasons {
		if r == "names this person" {
			return true
		}
	}
	return false
}
