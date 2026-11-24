//go:build !windows

package verdict

// connectFilterPort has nothing to connect to: filter communication ports are
// a Windows filter manager facility. macOS uses the Unix socket
// (listener_darwin.go) and Linux the in-process fanotify enforcer.
func connectFilterPort() (FilterPort, error) { return nil, ErrNoShim }
