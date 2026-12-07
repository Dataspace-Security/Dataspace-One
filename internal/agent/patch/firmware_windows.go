//go:build windows

package agent

import (
	"context"
	"strings"

	"golang.org/x/sys/windows/registry"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// P2: Windows firmware. The agent cannot read the current flash image, so it
// does not flash anything itself. A firmware package is the vendor's own
// updater, run only when the signed manifest says that updater carries its
// own recovery (vendor_recovery) and only on the model its detect_id names.

const biosKey = `HARDWARE\DESCRIPTION\System\BIOS`

// firmwareInventory reads the BIOS version and model from the registry
// Windows fills at boot from SMBIOS. No command runs.
func firmwareInventory() []patchtypes.InventoryItem {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, biosKey, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	get := func(name string) string {
		v, _, err := k.GetStringValue(name)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(v)
	}
	model := get("SystemSKU")
	if model == "" || strings.EqualFold(model, "To be filled by O.E.M.") {
		model = get("SystemProductName")
	}
	return biosItems(get("BIOSVersion"), get("BIOSVendor"), model)
}

// FirmwareVersion reports this machine's BIOS version for a detect id.
func (w *Windows) FirmwareVersion(detectID string) (string, bool) {
	return firmwareVersionIn(firmwareInventory(), detectID)
}

// installFirmware runs the vendor's updater. A BIOS update is staged by the
// updater and written during the next restart, so a clean exit is
// pending_reboot, not installed: verification reads the version after the
// restart.
func installFirmware(ctx context.Context, p manifest.Package, file string) Result {
	if p.Firmware == nil || !p.Firmware.VendorRecovery {
		// Unsupported is not a failure: it uses no retry and cannot pause a ring.
		return Result{State: "not_applicable", ExitCode: -1, Detail: "unsupported on this device: the agent cannot hold the current firmware image, and the package does not declare vendor recovery"}
	}
	if _, why := channelInventory(p); why != "" {
		return Result{State: "failed", ExitCode: -1, Detail: why}
	}
	if _, ok := firmwareVersionIn(firmwareInventory(), p.Firmware.DetectID); !ok {
		return Result{State: "not_applicable", ExitCode: -1, Detail: "this device is not " + p.Firmware.DetectID + "; the firmware was not run"}
	}
	code, res := runInstaller(ctx, file, p.Firmware.Args...)
	if res != nil {
		return *res
	}
	r := classifyInstall(manifest.KindFirmware, code)
	if r.State == "installed" {
		r.State, r.Detail = "pending_reboot", "firmware update staged by the vendor updater; it is written at the next restart"
	}
	return r
}
