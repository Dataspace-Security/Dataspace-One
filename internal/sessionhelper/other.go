//go:build !windows

package sessionhelper

import (
	"errors"
	"log/slog"
)

// ErrUnsupported: only Windows separates the agent from the person's
// clipboard this way, and Linux and macOS clipboard watching is not built.
var ErrUnsupported = errors.New(ErrUnsupportedText)

// New returns nil where the helper is not supported.
func New(*slog.Logger) *Helper { return nil }

// Claim always succeeds where there is no helper to contend with.
func Claim() bool { return true }
