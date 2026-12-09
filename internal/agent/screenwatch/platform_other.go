//go:build !windows && !darwin

package screenwatch

// New returns nil: Linux has the fanotify screenshot watch instead
// (internal/agent/screencap_linux.go).
func New() Platform { return nil }
