//go:build darwin

package agent

import (
	"context"
	"os/exec"
	"time"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

// softwareUpdateItems is what Apple's softwareupdate found this machine
// lacks at its last scan. Best effort, like the Linux repositories.
func softwareUpdateItems(ctx context.Context) []patchtypes.InventoryItem {
	cctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := exec.CommandContext(cctx, "/usr/sbin/softwareupdate", softwareUpdateArgs...).CombinedOutput() // #nosec G204 -- a fixed command
	if err != nil && len(out) == 0 {
		return nil
	}
	return repoItems(sourceSoftwareUpdate, parseSoftwareUpdateList(string(out)))
}
