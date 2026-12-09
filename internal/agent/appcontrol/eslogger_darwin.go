//go:build darwin

package appcontrol

import (
	"bufio"
	"context"
	"os"
	"os/exec"
)

// eslogger is Apple's Endpoint Security logger. It needs root and the
// Full Disk Access privacy permission for the process that runs it (the
// agent's, granted by the MDM profile); without them it exits at once and
// the monitor polls instead.
const esloggerPath = "/usr/bin/eslogger"

// StreamExecs runs eslogger and hands every exec to handle until ctx ends
// or eslogger stops. It reports false at once when eslogger is absent.
func StreamExecs(ctx context.Context, handle func(Proc)) bool {
	if _, err := os.Stat(esloggerPath); err != nil || os.Geteuid() != 0 {
		return false
	}
	cmd := exec.CommandContext(ctx, esloggerPath, "exec", "--format", "json")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return false
	}
	if err := cmd.Start(); err != nil {
		return false
	}
	sc := bufio.NewScanner(out)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	got := false
	for sc.Scan() {
		if p, ok := ParseESLoggerExec(sc.Bytes()); ok {
			got = true
			handle(p)
		}
	}
	_ = cmd.Wait()
	return got
}
