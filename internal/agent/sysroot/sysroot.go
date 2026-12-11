// Package sysroot names the Windows directory (C:\Windows) the agent runs
// system tools from.
//
// The SystemRoot environment variable is what Windows sets for a service,
// but a process started with a trimmed environment (a scheduled task, a
// test harness, a child the agent started with a clean environment) may not
// have it; joining "" with System32 then runs a relative path, from
// wherever the working directory is. Path falls back to the Windows API.
package sysroot

import "os"

// Path is the Windows directory: %SystemRoot% when set, otherwise what
// GetSystemWindowsDirectory reports. Off Windows it is %SystemRoot%, which
// is normally empty (tests set it).
func Path() string {
	if r := os.Getenv("SystemRoot"); r != "" {
		return r
	}
	return fallback()
}
