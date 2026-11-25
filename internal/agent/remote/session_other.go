//go:build !linux && !darwin && !windows

package remote

// DefaultSessions has no source of desktop sessions on this OS, so every
// helper is refused.
func DefaultSessions() Sessions { return nil }
