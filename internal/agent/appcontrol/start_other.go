//go:build !linux

package appcontrol

import (
	"context"
	"errors"
	"log/slog"
)

// ErrUnsupported: this platform has no exec gate yet.
var ErrUnsupported = errors.New("appcontrol: not enforced on this platform")

// Start blocks nothing here.
func Start(_ context.Context, _ Options, _ *slog.Logger) error { return ErrUnsupported }
