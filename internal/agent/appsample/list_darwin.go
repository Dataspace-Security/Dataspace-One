//go:build darwin

package appsample

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// Platform is the macOS lister: ps for the running programs, then lsof for
// the files the watched ones hold open. Both ship with macOS. lsof needs
// the agent's root to see other users' processes.
func Platform() Lister { return lsofLister{} }

type lsofLister struct{}

func (lsofLister) OpenFiles(ctx context.Context, want func(string, bool) bool) ([]OpenFile, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "/bin/ps", "-axww", "-o", "pid=,user=,comm=").Output()
	if err != nil {
		return nil, err
	}
	procs := map[int]Proc{}
	var pids []string
	for _, p := range ParsePS(out) {
		if want(p.Exe, false) {
			procs[p.PID] = p
			pids = append(pids, strconv.Itoa(p.PID))
		}
	}
	if len(pids) == 0 {
		return nil, nil // nothing watched is running: no lsof at all
	}
	// lsof exits 1 when some pid has gone; what it printed still stands.
	out, _ = exec.CommandContext(cctx, "/usr/sbin/lsof", "-n", "-P", "-w", "-F", "ftn", "-p", strings.Join(pids, ",")).Output() // #nosec G204 -- fixed program; pids are numbers
	return ParseLsof(out, procs), nil
}
