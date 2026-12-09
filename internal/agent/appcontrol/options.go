package appcontrol

// Options wires the gate to the agent.
type Options struct {
	// Current is the matcher in force now (nil: nothing listed); called
	// for every start, so it must be cheap.
	Current func() *Matcher
	// Record is told of every hit, stopped or not.
	Record func(h Hit, pid int32, blocked bool)
	// Identify looks up signers and packages (an IdentityCache); nil means
	// publisher rules never match.
	Identify func(string) Identity
	// Authorized reports a temporary authorization (exception grant) for a
	// rule or an executable hash.
	Authorized func(ruleID, sha256 string) bool
	// OwnPID is never gated.
	OwnPID int32
}
