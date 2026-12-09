package automation

import (
	"fmt"

	"github.com/dataspace-security/dssone/internal/protocol"
)

// Risk is the PRD's action risk level. Every action in the workflow
// catalogue carries one, and the engine's rules for running it follow from
// it alone:
//
//	R0 read           runs
//	R1 draft          runs
//	R2 low impact     runs
//	R3 operational    an approval, or a narrow pre-authorisation recorded on
//	                  the workflow version by someone other than its author
//	R4 high impact    always an approval, decided by neither the version's
//	                  author nor whoever triggered the run, and a recovery
//	                  plan written on the action when it was saved
type Risk string

const (
	R0 Risk = "R0"
	R1 Risk = "R1"
	R2 Risk = "R2"
	R3 Risk = "R3"
	R4 Risk = "R4"
)

// Rank orders risks, R0 = 0 .. R4 = 4; -1 for anything else.
func (r Risk) Rank() int {
	switch r {
	case R0:
		return 0
	case R1:
		return 1
	case R2:
		return 2
	case R3:
		return 3
	case R4:
		return 4
	}
	return -1
}

// Valid reports whether r names a level.
func (r Risk) Valid() bool { return r.Rank() >= 0 }

// Label is the level's name in a sentence.
func (r Risk) Label() string {
	switch r {
	case R0:
		return "read"
	case R1:
		return "draft"
	case R2:
		return "low impact"
	case R3:
		return "operational"
	case R4:
		return "high impact"
	}
	return string(r)
}

// ScriptTierRisk maps a script library tier onto the PRD's risk levels:
// read-only (the "low" tier) is R2, change ("medium") is R3, high is R4.
// It is the one place the mapping lives; anything that needs a tier's risk
// -- the workflow catalogue, the run gate, the console's badge -- asks it.
//
// A read-only script is R2 rather than R0: it still runs code on a device,
// and the lint that holds it to read-only is a pattern check, not proof.
// An unknown tier is R4, so a tier added later is treated as the highest
// until someone decides otherwise.
func ScriptTierRisk(tier string) Risk {
	switch tier {
	case protocol.ScriptTierReadOnly:
		return R2
	case protocol.ScriptTierChange:
		return R3
	case protocol.ScriptTierHigh:
		return R4
	}
	return R4
}

// HardCap is the most targets one action of a level may touch in one run,
// whatever the action's own bound says. The bound is per run: a schedule
// that would isolate every laptop in the fleet is refused, not slowed.
func HardCap(r Risk) int {
	switch r {
	case R0:
		return 1000
	case R1:
		return 200
	case R2:
		return 200
	case R3:
		return 50
	case R4:
		return 10
	}
	return 0
}

// Gate is what the engine must do before an action of some risk runs.
type Gate string

const (
	// GateRun: run it.
	GateRun Gate = "run"
	// GatePreauthorised: an R3 action covered by its pre-authorisation.
	GatePreauthorised Gate = "preauthorised"
	// GateApproved: an R3 or R4 action a person approved for this run.
	GateApproved Gate = "approved"
	// GateAskApproval: file an approval request and wait.
	GateAskApproval Gate = "ask_approval"
	// GateRefuse: never run it (no approval engine wired, no recovery plan,
	// or a pre-authorisation exceeded with nobody to ask).
	GateRefuse Gate = "refuse"
)

// GateInput is everything the risk rule looks at.
type GateInput struct {
	Risk    Risk
	Targets int
	// Preauth is the pre-authorisation's target bound, 0 for none.
	Preauth int
	// Approved is set when an approval for this action of this run was
	// granted by an eligible person; ApprovedTargets is the count it named.
	Approved        bool
	ApprovedTargets int
	// HaveGate says whether an approval engine is wired.
	HaveGate     bool
	RecoveryPlan string
}

// Decide applies the PRD's risk rule. The reason is a sentence for the run
// log. Pure, so the rule can be read and tested in one place.
func Decide(in GateInput) (Gate, string) {
	switch in.Risk {
	case R0, R1, R2:
		return GateRun, fmt.Sprintf("%s (%s) runs without approval", in.Risk, in.Risk.Label())
	case R3, R4:
	default:
		return GateRefuse, fmt.Sprintf("unknown risk level %q; refused", in.Risk)
	}
	if in.Risk == R4 && in.RecoveryPlan == "" {
		return GateRefuse, "an R4 action needs a recovery plan; refused"
	}
	if in.Approved {
		if in.Targets > in.ApprovedTargets {
			return GateRefuse, fmt.Sprintf("the approval covered %d targets and the action now reaches %d; refused",
				in.ApprovedTargets, in.Targets)
		}
		return GateApproved, fmt.Sprintf("%s approved for %d targets", in.Risk, in.ApprovedTargets)
	}
	if in.Risk == R3 && in.Preauth > 0 && in.Targets <= in.Preauth {
		return GatePreauthorised, fmt.Sprintf("R3 pre-authorised on this version for up to %d targets", in.Preauth)
	}
	if !in.HaveGate {
		why := "R4 always needs an approval"
		if in.Risk == R3 {
			why = "R3 needs an approval or a pre-authorisation covering this many targets"
		}
		return GateRefuse, why + ", and no approval engine is connected; refused (fail closed)"
	}
	return GateAskApproval, fmt.Sprintf("%s (%s) needs an approval", in.Risk, in.Risk.Label())
}
