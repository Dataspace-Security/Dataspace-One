package main

import (
	"os"
	"runtime"
	"runtime/debug"
)

// Part L / Rule 21: the agent stays under 200 MB resident and a small share
// of the CPU. These are the process-wide guards; scans and downloads also
// throttle themselves.
const (
	// agentMemoryLimit is a soft limit: the garbage collector works harder as
	// the heap nears it, keeping the process under the 200 MB budget with
	// room for stacks and the runtime.
	agentMemoryLimit = 170 << 20
	// agentMaxProcs caps how many cores Go code runs on at once, so a burst
	// of inspection cannot take over a laptop.
	agentMaxProcs = 2
)

// applyResourceBudget sets the limits unless the operator set GOMEMLIMIT or
// GOMAXPROCS explicitly (support diagnosis on a large server).
func applyResourceBudget() {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(agentMemoryLimit)
	}
	if os.Getenv("GOMAXPROCS") == "" && runtime.GOMAXPROCS(0) > agentMaxProcs {
		runtime.GOMAXPROCS(agentMaxProcs)
	}
}
