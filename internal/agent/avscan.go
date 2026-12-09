package agent

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/avinventory"
)

// Antivirus and EDR inventory (Rule 22): which security products run here,
// and whether Microsoft Defender excludes the agent's program and data
// folders. Read a minute after start and every six hours; the heartbeat
// carries the last result. Read only: the agent never changes another
// product's settings.

const avFirstLook = time.Minute

func (a *Agent) avInventoryLoop(ctx context.Context) {
	t := time.NewTimer(avFirstLook)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		a.avProducts.Set(avinventory.Detect(ctx, avinventory.System(), runtime.GOOS, a.avRequired()))
		t.Reset(avinventory.Every)
	}
}

// avRequired are the folders an antivirus should exclude on this device:
// the folder the agent runs from and its data folder.
func (a *Agent) avRequired() []string {
	var out []string
	if exe, err := os.Executable(); err == nil {
		out = append(out, filepath.Dir(exe))
	}
	if a.cfg.DataDir != "" {
		out = append(out, a.cfg.DataDir)
	}
	return out
}
