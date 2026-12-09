package appcontrol

// Options wires the gate to the agent.
type Options struct {
	// Current is the matcher in force now (nil: nothing listed); called
	// for every start, so it must be cheap.
	Current func() *Matcher
	// Record is told of every matched start, blocked or not.
	Record func(h Hit, pid int32, blocked bool)
	// OwnPID is never gated.
	OwnPID int32
}
