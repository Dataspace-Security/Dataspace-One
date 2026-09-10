//go:build !windows

package main

import (
	"context"
	"log/slog"
)

// runService is a no-op off Windows: there is no service control manager, and
// signal handling in main already provides the same lifecycle.
func runService(ctx context.Context, _ *slog.Logger) (context.Context, func()) {
	return ctx, func() {}
}
