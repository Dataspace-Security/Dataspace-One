package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"testing"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/agent/verdict"
)

// stubShimSeams replaces the platform seams: no channel to listen on (as on
// Linux and macOS) and a fake enforcer that records whether it was started.
func stubShimSeams(t *testing.T, enforcer func() error) *int {
	t.Helper()
	origListen, origStart := listenVerdicts, startLocalEnforcer
	t.Cleanup(func() { listenVerdicts, startLocalEnforcer = origListen, origStart })

	started := 0
	listenVerdicts = func() (net.Listener, error) { return nil, verdict.ErrNoShim }
	startLocalEnforcer = func(context.Context, *verdict.Server, *slog.Logger, verdict.LocalOptions) error {
		started++
		return enforcer()
	}
	return &started
}

func shimTestAgent(mode config.Mode) *Agent {
	return &Agent{cfg: config.Config{Mode: mode}, log: slog.New(slog.DiscardHandler)}
}

func TestMonitorModeNeverStartsTheLocalEnforcer(t *testing.T) {
	started := stubShimSeams(t, func() error { return nil })
	shimTestAgent(config.ModeMonitor).shimLoop(context.Background())
	if *started != 0 {
		t.Errorf("enforcer started %d times in monitor mode, want 0", *started)
	}
}

func TestEnforceModeStartsTheLocalEnforcerWhenThereIsNoShim(t *testing.T) {
	started := stubShimSeams(t, func() error { return nil })
	shimTestAgent(config.ModeEnforce).shimLoop(context.Background())
	if *started != 1 {
		t.Errorf("enforcer started %d times in enforce mode, want 1", *started)
	}
}

// Every enforcer failure leaves the agent monitoring: shimLoop returns, never
// panics, and never propagates an error that would stop the agent.
func TestLocalEnforcerFailuresDoNotStopTheAgent(t *testing.T) {
	for name, err := range map[string]error{
		"unavailable": fmt.Errorf("%w: fanotify_init: operation not permitted", verdict.ErrEnforcerUnavailable),
		"no shim":     verdict.ErrNoShim,
		"other":       errors.New("fanotify read: boom"),
	} {
		started := stubShimSeams(t, func() error { return err })
		shimTestAgent(config.ModeEnforce).shimLoop(context.Background())
		if *started != 1 {
			t.Errorf("%s: enforcer started %d times, want 1", name, *started)
		}
	}
}
