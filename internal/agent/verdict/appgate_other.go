//go:build !linux

package verdict

import (
	"context"
	"log/slog"
	"time"
)

// AppGateOptions configure StartAppGate.
type AppGateOptions struct {
	Channels     func() map[string]bool
	HardDeadline time.Duration
}

// StartAppGate: the Bluetooth and messaging-app gate is Linux only; Windows
// needs the minifilter and macOS Endpoint Security.
func StartAppGate(context.Context, *Server, *slog.Logger, AppGateOptions) error {
	return ErrNoShim
}
