//go:build linux

package remote

// DefaultSessions is the OS's word on desktop sessions here: logind's active
// seat0 session against the uid the kernel gives for the helper socket's
// peer.
func DefaultSessions() Sessions { return LogindSessions{Logind: Loginctl{}} }
