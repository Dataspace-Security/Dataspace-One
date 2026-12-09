package agent

import (
	"context"
	"log/slog"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/printgate"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
)

// RunningConfig is the configuration the agent started with, after the
// tamper guard enforced the pinned fields.
func (a *Agent) RunningConfig() config.Config { return a.cfg }

// ShortenRetries makes the agent ask again quickly after the control plane
// rejects it or refuses a recovery, and returns what puts them back. Call it
// before starting an agent and restore after stopping it: the loops read the
// values without a lock.
func ShortenRetries(d time.Duration) (restore func()) {
	oldRejected, oldRefused := rejectedRetry, recoveryRefusedRetry
	rejectedRetry, recoveryRefusedRetry = d, d
	return func() { rejectedRetry, recoveryRefusedRetry = oldRejected, oldRefused }
}

// ExceptionSeq is the sequence number of the exceptions document the agent
// holds, 0 for none.
func (a *Agent) ExceptionSeq() int64 { return a.exceptions.Seq() }

// ReplacePrintSpooler makes the print gate use sp until restore is called.
func ReplacePrintSpooler(sp printgate.Spooler) (restore func()) {
	old := printSpooler
	printSpooler = func(string) (printgate.Spooler, error) { return sp, nil }
	return func() { printSpooler = old }
}

// ReplaceAppGate swaps the Linux app gate for fn until restore is called.
func ReplaceAppGate(fn func(ctx context.Context, srv *verdict.Server, opt verdict.AppGateOptions) error) (restore func()) {
	old := startAppGate
	startAppGate = func(ctx context.Context, srv *verdict.Server, _ *slog.Logger, opt verdict.AppGateOptions) error {
		return fn(ctx, srv, opt)
	}
	return func() { startAppGate = old }
}
