//go:build !windows

package discovery

import "github.com/dataspace-security/dssone/internal/agent/collectors"

// defaultRoots are where user data lives off Windows.
//
// DLP-1: every user's home under /home or /Users when the agent is a root
// daemon, rather than root's own home, which is nobody's work; the current
// user's home for a per-user agent. Configured roots replace this entirely.
func defaultRoots() []string {
	if homes := collectors.UserHomes(); len(homes) > 0 {
		return homes
	}
	return []string{"."}
}
