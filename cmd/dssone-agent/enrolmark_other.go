//go:build !windows

package main

import "log/slog"

// markEnrolled, clearEnrolled and migrateEnrolMark exist for the Windows
// installer's launch condition; other platforms' packages read the identity
// file directly.
func markEnrolled(string, *slog.Logger) {}
func clearEnrolled()                    {}
func migrateEnrolMark(*slog.Logger)     {}

// registerSessionHelper and unregisterSessionHelper: dssone-session is
// Windows only.
func registerSessionHelper(string, *slog.Logger) {}
func unregisterSessionHelper()                   {}
