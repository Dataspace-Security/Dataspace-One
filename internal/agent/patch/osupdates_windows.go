//go:build windows

package agent

import (
	"context"
	"time"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

// windowsUpdateItems is what Windows Update knows this machine lacks, from
// its last scan. Best effort: a disabled Windows Update service or a search
// error reports nothing, never a failed inventory.
func windowsUpdateItems(ctx context.Context) []patchtypes.InventoryItem {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	out, err := powershell(cctx, wuSearchScript)
	if err != nil {
		return nil
	}
	return repoItems(sourceWindowsUpdate, parseWUSearch(out))
}
