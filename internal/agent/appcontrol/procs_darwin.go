//go:build darwin

package appcontrol

import (
	"context"
	"os/exec"
	"time"
)

// ListProcesses runs ps(1). proc_listpids would avoid a process start per
// sample but needs cgo, which the agent does not use; ps costs a few
// milliseconds.
func ListProcesses() ([]Proc, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/bin/ps", "-axww", "-o", "pid=,ppid=,uid=,user=,comm=").Output()
	if err != nil {
		return nil, err
	}
	return ParsePS(string(out)), nil
}
