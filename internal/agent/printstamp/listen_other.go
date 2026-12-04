//go:build !windows

package printstamp

import (
	"context"
	"log/slog"
)

// ListenNamedPipe is a no-op off Windows: there is no print processor and no
// named pipe. The print collector never sets PrintStamped here.
func ListenNamedPipe(ctx context.Context, _ *Cache, _ *slog.Logger) error {
	<-ctx.Done()
	return ctx.Err()
}
