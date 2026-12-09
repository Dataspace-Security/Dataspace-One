//go:build !windows

package main

// writeEventLog has no system log to write to off Windows: systemd and
// launchd capture the agent's standard error, where the reason is already.
func writeEventLog(string) {}
