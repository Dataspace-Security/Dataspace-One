// Package posture computes the workspace's posture score (gap G2), the
// number the Overview's gauge and the sidebar's Posture card show.
//
// The formula is the one the product owner agreed (2026-11-28) and nothing
// else: the score is out of 100, made of four equal parts of 25 points, each
// the same figure as the Overview card of that name --
//
//	devices protected     protected devices of the enrolled fleet (GET /home)
//	policies enforcing    switched-on policies in the Enforce stage, scaled by
//	                      the share of devices checking in set to Enforce mode
//	incidents within SLA  open incidents not past their SLA (all, when none is open)
//	patch compliance      fully patched devices (GET /patch/compliance)
//
// "Policies enforcing" is scaled because a policy only enforces where a device
// is set to Enforce: with every device in Monitor it earns 0, however many
// policies are in the Enforce stage (round-4 decision O1, 2026-11-29).
//
// A part earns 25 x its share, rounded to a whole point, and the score is the
// sum of the four parts' points, so the parts shown always add up to it. A
// part with nothing to measure yet (no devices, no policy switched on, no
// approved patch, Patcher not in the plan) earns 0 and says why. "Previous"
// is the stored score of seven days ago; the quick wins are the lowest-
// scoring parts that the workspace can raise itself.
//
// Pure: no database and no clock, so the tests pin every rule.
package posture

import (
	"fmt"
	"math"
	"sort"
)

// MaxPoints is each part's share of the 100.
const MaxPoints = 25

// Formula is the one-sentence explanation the console shows as the gauge's
// tooltip. Keep it in step with Compute.
const Formula = "Out of 100: four equal parts of 25 points, for devices protected, policies enforcing (scaled by the share of devices checking in that are set to Enforce), incidents within SLA and patch compliance; each part earns 25 × its share, and a part with nothing to measure yet earns 0."

// Factor keys, in the order the parts are listed.
const (
	KeyDevices  = "devices"
	KeyPolicies = "policies"
	KeySLA      = "sla"
	KeyPatches  = "patches"
)

// Patch states the API hands in.
const (
	PatchMeasured     = "measured"
	PatchNotInPlan    = "not_in_plan"
	PatchNoCatalogue  = "no_catalogue"
	PatchNoDevices    = "no_devices"
	PatchNotAvailable = "unavailable"
)

// Input is every fact the score depends on.
type Input struct {
	DevicesProtected int
	DevicesFleet     int

	PoliciesEnforcing int
	PoliciesEnabled   int
	// DevicesLive is the devices checking in (home's Live); DevicesInEnforce
	// those of them set to Enforce mode with the emergency stop off (home's
	// InEnforceMode). Their share scales "Policies enforcing".
	DevicesLive      int
	DevicesInEnforce int

	IncidentsOpen int
	IncidentsLate int

	// PatchState is one of the Patch* constants; PatchCompliant and
	// PatchTotal count only when it is PatchMeasured.
	PatchState     string
	PatchCompliant int
	PatchTotal     int
}

// Factor is one of the four parts.
type Factor struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	// Points is 0..Max.
	Points int `json:"points"`
	Max    int `json:"max"`
	// Numerator of Denominator is the share the points come from.
	Numerator   int `json:"numerator"`
	Denominator int `json:"denominator"`
	// Percent is the share, rounded; nil when nothing is measured.
	Percent *int `json:"percent"`
	// Measured is false when the part has nothing to measure yet.
	Measured bool `json:"measured"`
	// Detail says what the figure counts, or why it is not measured.
	Detail string `json:"detail"`
	// Actionable is false when the workspace cannot raise the part itself
	// (Patcher not in the plan, the patch service unavailable).
	Actionable bool `json:"actionable"`
	// DevicesEnforcing of DevicesLive is the scale on "Policies enforcing":
	// the devices checking in set to Enforce mode. Set on that part only,
	// once a policy is switched on.
	DevicesEnforcing *int `json:"devices_enforcing,omitempty"`
	DevicesLive      *int `json:"devices_live,omitempty"`
}

// QuickWin is a part below its maximum, and what fixing it is worth.
type QuickWin struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	// Gain is the points the part is short of its maximum.
	Gain   int    `json:"gain"`
	Action string `json:"action"`
}

// Result is the score and its parts.
type Result struct {
	Score     int        `json:"score"`
	Max       int        `json:"max"`
	Factors   []Factor   `json:"factors"`
	QuickWins []QuickWin `json:"quick_wins"`
}

// QuickWinLimit is how many quick wins are named.
const QuickWinLimit = 2

// clamp keeps n within 0..limit.
func clamp(n, limit int) int {
	return min(max(n, 0), max(limit, 0))
}

func share(num, den int) (points int, percent *int) {
	if den <= 0 {
		return 0, nil
	}
	if num < 0 {
		num = 0
	}
	if num > den {
		num = den
	}
	p := int(math.Round(float64(num) * 100 / float64(den)))
	return int(math.Round(float64(MaxPoints) * float64(num) / float64(den))), &p
}

// Compute returns the score for the facts.
func Compute(in Input) Result {
	var factors []Factor

	// Devices protected.
	{
		f := Factor{Key: KeyDevices, Label: "Devices protected", Max: MaxPoints,
			Numerator: in.DevicesProtected, Denominator: in.DevicesFleet, Actionable: true}
		if in.DevicesFleet > 0 {
			f.Points, f.Percent = share(in.DevicesProtected, in.DevicesFleet)
			f.Measured = true
			f.Detail = "Devices reporting, on a live policy and set to Enforce on an OS that can block, of the enrolled fleet."
		} else {
			f.Detail = "No device is enrolled yet, so nothing is protected."
		}
		factors = append(factors, f)
	}

	// Policies enforcing: the policies' share times the devices' share, so
	// a policy in the Enforce stage counts only as far as the fleet that is
	// set to carry it out.
	{
		f := Factor{Key: KeyPolicies, Label: "Policies enforcing", Max: MaxPoints,
			Numerator: in.PoliciesEnforcing, Denominator: in.PoliciesEnabled, Actionable: true}
		if in.PoliciesEnabled > 0 {
			pe := clamp(in.PoliciesEnforcing, in.PoliciesEnabled)
			dl := max(in.DevicesLive, 0)
			de := clamp(in.DevicesInEnforce, dl)
			f.DevicesEnforcing, f.DevicesLive = &de, &dl
			f.Measured = true
			scale := 0.0
			if dl > 0 {
				scale = float64(pe) / float64(in.PoliciesEnabled) * float64(de) / float64(dl)
			}
			p := int(math.Round(100 * scale))
			f.Points, f.Percent = int(math.Round(float64(MaxPoints)*scale)), &p
			if dl == 0 {
				f.Detail = fmt.Sprintf("%d of %d switched-on policies are set to Enforce, but no device is checking in, so none is enforced anywhere.", pe, in.PoliciesEnabled)
			} else {
				f.Detail = fmt.Sprintf("%d of %d switched-on policies are set to Enforce, scaled by the %d of %d devices checking in that are set to Enforce mode.", pe, in.PoliciesEnabled, de, dl)
			}
		} else {
			f.Detail = "No policy is switched on yet."
		}
		factors = append(factors, f)
	}

	// Incidents within SLA. No open incident is a full part: nothing is late.
	{
		late := in.IncidentsLate
		if late > in.IncidentsOpen {
			late = in.IncidentsOpen
		}
		f := Factor{Key: KeySLA, Label: "Incidents within SLA", Max: MaxPoints,
			Numerator: in.IncidentsOpen - late, Denominator: in.IncidentsOpen,
			Measured: true, Actionable: true}
		if in.IncidentsOpen > 0 {
			f.Points, f.Percent = share(in.IncidentsOpen-late, in.IncidentsOpen)
			f.Detail = "Open incidents not past their SLA, of every open incident."
		} else {
			full := 100
			f.Points, f.Percent = MaxPoints, &full
			f.Detail = "No incident is open, so none is past its SLA."
		}
		factors = append(factors, f)
	}

	// Patch compliance.
	{
		f := Factor{Key: KeyPatches, Label: "Patch compliance", Max: MaxPoints, Actionable: true}
		switch in.PatchState {
		case PatchMeasured:
			if in.PatchTotal > 0 {
				f.Numerator, f.Denominator = in.PatchCompliant, in.PatchTotal
				f.Points, f.Percent = share(in.PatchCompliant, in.PatchTotal)
				f.Measured = true
				f.Detail = "Devices with every approved patch, of the fleet Patcher manages; unconfirmed devices count as not patched."
			} else {
				f.Detail = "No device reports to Patcher yet."
			}
		case PatchNoCatalogue:
			f.Detail = "No patch is approved yet, so there is nothing to be fully patched against."
		case PatchNoDevices:
			f.Detail = "No device reports to Patcher yet."
		case PatchNotInPlan:
			f.Detail = "Patcher is not part of this workspace's plan, so patch compliance is not measured."
			f.Actionable = false
		default:
			f.Detail = "Patch compliance could not be read."
			f.Actionable = false
		}
		factors = append(factors, f)
	}

	r := Result{Max: 4 * MaxPoints, Factors: factors, QuickWins: []QuickWin{}}
	for _, f := range factors {
		r.Score += f.Points
	}

	// Quick wins: the lowest-scoring parts below their maximum that the
	// workspace can raise itself; ties go to the bigger gain, then list order.
	cands := make([]Factor, 0, len(factors))
	for _, f := range factors {
		if f.Points < f.Max && f.Actionable {
			cands = append(cands, f)
		}
	}
	sort.SliceStable(cands, func(i, j int) bool { return cands[i].Points < cands[j].Points })
	for _, f := range cands {
		if len(r.QuickWins) == QuickWinLimit {
			break
		}
		r.QuickWins = append(r.QuickWins, QuickWin{
			Key: f.Key, Label: f.Label, Gain: f.Max - f.Points, Action: actionFor(f),
		})
	}
	return r
}

func actionFor(f Factor) string {
	switch f.Key {
	case KeyDevices:
		if !f.Measured {
			return "Add your first device"
		}
		return "Fix the devices that are not protected"
	case KeyPolicies:
		if !f.Measured {
			return "Switch on a policy"
		}
		policiesShort := f.Numerator < f.Denominator
		devicesShort := f.DevicesLive != nil && f.DevicesEnforcing != nil &&
			(*f.DevicesLive == 0 || *f.DevicesEnforcing < *f.DevicesLive)
		switch {
		case f.DevicesLive != nil && *f.DevicesLive == 0:
			return "Get devices checking in, set to Enforce mode"
		case policiesShort && devicesShort:
			return "Move policies to Enforce and set devices to Enforce mode"
		case devicesShort:
			return "Set the devices checking in to Enforce mode"
		}
		return "Move policies from Simulate or Notify to Enforce"
	case KeySLA:
		return "Triage the incidents past their SLA"
	case KeyPatches:
		if f.Measured {
			return "Install the missing approved patches"
		}
		return "Approve patches in Patcher"
	}
	return ""
}

// Band is the headline phrase for a score: "well protected" from 85,
// "mostly protected" from 60, "partly protected" from 35, else "exposed".
func Band(score int) string {
	switch {
	case score >= 85:
		return "well protected"
	case score >= 60:
		return "mostly protected"
	case score >= 35:
		return "partly protected"
	default:
		return "exposed"
	}
}
