package agent

import (
	"context"
	"time"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

// hyperVItems reports the Hyper-V guests on this host (hyperv.go). Best
// effort: no Hyper-V role, or a failing cmdlet, reports nothing.
func hyperVItems(ctx context.Context) []patchtypes.InventoryItem {
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := powershell(cctx, hyperVScript)
	if err != nil {
		return nil
	}
	return parseHyperV(out)
}
