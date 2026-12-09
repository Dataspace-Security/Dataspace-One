//go:build !windows

package agent

// windowsBusy is Windows only.
func windowsBusy() (bool, string) { return false, "" }
