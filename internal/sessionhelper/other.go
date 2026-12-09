//go:build !windows && !linux && !darwin

package sessionhelper

import "log/slog"

// ErrUnsupportedText is why New returns nil here.
const ErrUnsupportedText = "the session helper does not run on this system"

// New returns nil where the helper is not supported.
func New(*slog.Logger) *Helper { return nil }

// Claim always succeeds where there is no helper to contend with.
func Claim() bool { return true }
