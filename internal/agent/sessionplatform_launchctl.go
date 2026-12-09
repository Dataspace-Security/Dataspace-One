//go:build linux || darwin

package agent

import (
	"context"
	"os/exec"
	"time"
)

func runLaunchctl(args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "/bin/launchctl", args...).Run() // #nosec G204 -- a fixed program
}
