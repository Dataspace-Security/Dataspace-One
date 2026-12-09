package main

import (
	"log/slog"
	"os"
	"runtime"
	"runtime/debug"

	"github.com/dataspace-security/dssone/internal/agent/throttle"
)

// Part L / Rule 21: the agent stays under 200 MB resident, under 2% of a core
// in steady state and under 15% of one core while it scans. These are the
// process-wide guards; the discovery scan also paces itself against the CPU
// budget and runs at background priority (internal/agent/throttle), and
// large downloads wait for an unmetered network. The CI gate that holds the
// numbers is internal/agent/budgetgate.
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
// GOMAXPROCS explicitly (support diagnosis on a large server), and lowers the
// process one step below normal CPU priority so the user's applications come
// first when the machine is busy. DSSONE_NORMAL_PRIORITY=1 keeps normal
// priority, for a server where the agent's decisions matter more than
// anything else running.
func applyResourceBudget(log *slog.Logger) {
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(agentMemoryLimit)
	}
	if os.Getenv("GOMAXPROCS") == "" && runtime.GOMAXPROCS(0) > agentMaxProcs {
		runtime.GOMAXPROCS(agentMaxProcs)
	}
	if os.Getenv("DSSONE_NORMAL_PRIORITY") != "1" {
		if err := throttle.LowerProcessPriority(); err != nil {
			log.Warn("could not lower the agent's CPU priority; it runs at normal priority", "err", err)
		}
	}
}
