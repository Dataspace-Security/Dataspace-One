package policy

// Stage is how a policy's verdict is applied while it is being proven.
//
// A new DLP rule written against real data almost always matches more than
// its author expected. The stages let it meet the fleet gradually:
// simulate records what it would do and changes nothing; notify tells the
// user and lets them carry on; enforce applies the policy's own verdict.
type Stage string

const (
	StageSimulate Stage = "simulate"
	StageNotify   Stage = "notify"
	// StageEnforce is stored as "enforce" and compiled as an empty Stage, so
	// a policy that is simply enforcing compiles exactly as it did before
	// stages existed.
	StageEnforce Stage = "enforce"
)

// ValidStage reports whether s names a stage.
func ValidStage(s Stage) bool {
	switch s {
	case StageSimulate, StageNotify, StageEnforce:
		return true
	}
	return false
}

// VerdictRank orders verdicts from least to most restrictive, as Evaluate
// does when two policies match.
func VerdictRank(v Verdict) int { return verdictRank(v) }

// ApplyStage returns p as it is compiled at stage.
//
// The stage is applied here, on the server, not by the agent: a bundle is
// signed once for every agent in the fleet, and an agent built before stages
// existed would ignore a field telling it to hold back and enforce the
// policy in full. Rewritten, the policy asks such an agent for no more than
// a log line (simulate) or a dismissible warning (notify).
//
//   - simulate: a verdict stronger than log becomes log, with nothing shown
//     to the user and no incident, redaction, sanitising or fail-closed.
//   - notify: a verdict stronger than warn becomes warn, the user is shown
//     the policy's message (or a default saying it is not enforced yet),
//     and create_incident is cleared (see below for what the server does).
//   - enforce: unchanged.
//
// A policy whose own verdict is already no stronger than the stage's is
// unchanged apart from carrying its stage.
//
// The server does not read CreateIncident off a staged policy: while a
// policy carries a stage, whether its events open an incident follows the
// compiled verdict (Verdict.OpensIncidentByDefault), as it always has, so a
// notify-stage policy's warnings still open incidents. The policy's own
// choice applies once it enforces. See internal/server/ingest.
func ApplyStage(p Policy, stage Stage) Policy {
	if stage == "" || stage == StageEnforce {
		p.Stage, p.IntendedVerdict = "", ""
		return p
	}
	p.Stage = stage
	if stage == StageSimulate {
		// A watermark is something people see; a simulated policy shows
		// nothing, whatever its verdict.
		p.Action.Watermark = false
	}
	ceiling := Log
	if stage == StageNotify {
		ceiling = Warn
	}
	if verdictRank(p.Action.Verdict) <= verdictRank(ceiling) {
		return p
	}
	p.IntendedVerdict = p.Action.Verdict
	p.Action.Verdict = ceiling
	p.Action.CreateIncident = false
	p.Action.RedactContent = false
	p.Action.SanitizeAttachment = false
	p.Action.FailClosed = false
	switch stage {
	case StageSimulate:
		p.Action.NotifyUser = false
		p.Action.Message = ""
	case StageNotify:
		p.Action.NotifyUser = true
		if p.Action.Message == "" {
			p.Action.Message = "This would be stopped by the \"" + p.Name +
				"\" policy. It is not enforced yet, so you can carry on."
		}
	}
	return p
}
