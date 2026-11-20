package agent

import "time"

// ShortenRetries makes the agent ask again quickly after the control plane
// rejects it or refuses a recovery, and returns what puts them back. Call it
// before starting an agent and restore after stopping it: the loops read the
// values without a lock.
func ShortenRetries(d time.Duration) (restore func()) {
	oldRejected, oldRefused := rejectedRetry, recoveryRefusedRetry
	rejectedRetry, recoveryRefusedRetry = d, d
	return func() { rejectedRetry, recoveryRefusedRetry = oldRejected, oldRefused }
}
