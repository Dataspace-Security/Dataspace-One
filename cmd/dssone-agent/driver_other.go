//go:build !windows

package main

import "log/slog"

// The enforcement driver is Windows only (macOS uses an Endpoint Security
// system extension the package activates; Linux uses fanotify).
func installEnforcementDriver(string, *slog.Logger) {}
func removeEnforcementDriver(*slog.Logger)          {}
