// Package supervise keeps the control plane's long-lived background loops
// alive. A panic in a goroutine nobody recovers takes the whole server
// process down with it -- every console session, agent connection and
// in-flight request -- for a fault in one sweep. Loop recovers it, logs it
// with the stack, counts it, and restarts the loop after a short backoff.
package supervise

import (
	"context"
	"fmt"
	"log/slog"
	"runtime/debug"
	"time"

	"github.com/dataspace-security/dssone/internal/server/metrics"
)

// WorkerPanics counts recovered panics per background worker.
const WorkerPanics = "dssone_worker_panics_total"

const (
	minBackoff = time.Second
	maxBackoff = time.Minute
)

// Loop runs fn until it returns normally or ctx is done. If fn panics, the
// panic is recovered, logged and counted against name, and fn is started
// again after a backoff (1s doubling to 1m) -- a loop's own Run re-enters
// its ticker, so a restart is the next iteration. A nil log uses the
// default logger; a nil reg counts nothing.
func Loop(ctx context.Context, log *slog.Logger, reg *metrics.Registry, name string, fn func(context.Context)) {
	if log == nil {
		log = slog.Default()
	}
	backoff := minBackoff
	for {
		if !runOnce(ctx, log, reg, name, fn) {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff *= 2; backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

// Recover is the per-iteration form for a loop that wants to stay in its own
// ticker: defer it around one pass. It logs and counts the panic exactly as
// Loop does and lets the caller carry on with the next pass.
func Recover(log *slog.Logger, reg *metrics.Registry, name string) {
	if v := recover(); v != nil {
		report(log, reg, name, v)
	}
}

// runOnce reports whether fn panicked.
func runOnce(ctx context.Context, log *slog.Logger, reg *metrics.Registry, name string, fn func(context.Context)) (panicked bool) {
	defer func() {
		if v := recover(); v != nil {
			report(log, reg, name, v)
			panicked = true
		}
	}()
	fn(ctx)
	return false
}

func report(log *slog.Logger, reg *metrics.Registry, name string, v any) {
	if log == nil {
		log = slog.Default()
	}
	log.Error("background worker panicked; recovered and restarting",
		"worker", name, "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
	if reg != nil {
		reg.Counter(WorkerPanics, "Background worker panics recovered.", map[string]string{"worker": name}, 1)
	}
}
