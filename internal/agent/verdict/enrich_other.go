//go:build !windows && !darwin

package verdict

// PlatformEnrich returns nil on Linux: the fanotify enforcer builds its
// requests in user mode and already fills every field (fanotify_linux.go).
func PlatformEnrich() func(Request) Request { return nil }
