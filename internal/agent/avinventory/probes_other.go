//go:build !windows

package avinventory

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// System is this machine's probes: install folders and running daemons.
func System() Probes {
	return Probes{
		Exists:    func(p string) bool { _, err := os.Stat(p); return err == nil },
		Processes: processes,
	}
}

// processes lists running process names: /proc on Linux, ps elsewhere.
func processes() map[string]bool {
	out := map[string]bool{}
	if runtime.GOOS == "linux" {
		comms, _ := filepath.Glob("/proc/[0-9]*/comm")
		for _, c := range comms {
			if b, err := os.ReadFile(c); err == nil {
				out[strings.TrimSpace(string(b))] = true
			}
		}
		return out
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "/bin/ps", "-axco", "command=").Output() // #nosec G204 -- fixed command
	if err != nil {
		return out
	}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out[l] = true
		}
	}
	return out
}
