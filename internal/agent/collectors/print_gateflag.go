package collectors

import "sync/atomic"

// PrintGateOwnsJobs is set while the agent's print gate (internal/agent/
// printgate) holds and decides every job. The Windows print collector, which
// only observes, then reports nothing, so a job is one event, not two.
var PrintGateOwnsJobs atomic.Bool
