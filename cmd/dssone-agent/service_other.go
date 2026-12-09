//go:build !windows

package main

import (
	"context"
	"log/slog"
	"os"

	"github.com/dataspace-security/dssone/internal/agent"
)

// runService is a no-op off Windows: there is no service control manager, and
// signal handling in main already provides the same lifecycle. There are no
// power notices either: the agent notices a sleep when it wakes.
func runService(ctx context.Context, _ *slog.Logger) (context.Context, func(), <-chan agent.PowerEvent) {
	return ctx, func() {}, nil
}

// supervised reports whether a service manager restarts the agent when it
// exits, which self-update relies on. systemd marks every unit it starts
// with INVOCATION_ID; a launchd daemon, like a systemd system service, is a
// child of process 1. A person running `dssone-agent run` in a terminal is
// neither, and an update would leave them with an agent that has stopped.
func supervised() bool {
	return os.Getenv("INVOCATION_ID") != "" || os.Getppid() == 1
}

// runningAsService is false off Windows: there is no service descriptor to
// harden, and systemd and launchd restart the agent on their own.
func runningAsService() bool { return false }
