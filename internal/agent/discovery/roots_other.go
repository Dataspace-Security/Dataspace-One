//go:build !windows

package discovery

import "os"

// defaultRoots are where user data lives off Windows.
//
// The home directory. Windows is the target platform and this exists so the
// scanner runs, and is testable, on a developer's machine.
func defaultRoots() []string {
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return []string{home}
	}
	return []string{"."}
}
