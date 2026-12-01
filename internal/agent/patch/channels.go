package agent

import (
	"strconv"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// repairArgv is the per-app repair command, when the manifest names one.
// The payload path is the program; these are its arguments and are not
// passed through a shell. Empty means the kind's own repair (msiexec /fa,
// or re-running the installer).
func repairArgv(p manifest.Package) []string {
	if p.Repair != nil && len(p.Repair.Args) > 0 {
		return p.Repair.Args
	}
	if p.Exe != nil && len(p.Exe.RepairArgs) > 0 {
		return p.Exe.RepairArgs
	}
	return nil
}

// channelInventory is what a successful driver, firmware or feature
// install adds to inventory. why is set when the package cannot be run.
func channelInventory(p manifest.Package) (patchtypes.InventoryItem, string) {
	switch p.Kind {
	case manifest.KindDriver:
		if p.Driver == nil || p.Driver.InfName == "" {
			return patchtypes.InventoryItem{}, "driver package has no inf name"
		}
		return patchtypes.InventoryItem{Kind: "driver", ID: p.Driver.InfName, Name: p.Title}, ""
	case manifest.KindFirmware:
		if p.Firmware == nil || len(p.Firmware.Args) == 0 || p.Firmware.DetectID == "" {
			return patchtypes.InventoryItem{}, "firmware packages need a vendor command; this agent does not flash UEFI"
		}
		return patchtypes.InventoryItem{Kind: "firmware", ID: p.Firmware.DetectID, Name: p.Title}, ""
	case manifest.KindFeature:
		if p.Feature == nil || p.Feature.TargetBuild < 10240 || len(p.Feature.Args) == 0 {
			return patchtypes.InventoryItem{}, "feature upgrades need a target build and the setup payload's arguments"
		}
		return patchtypes.InventoryItem{
			Kind: "feature", ID: strconv.Itoa(p.Feature.TargetBuild), Name: p.Title,
			Version: strconv.Itoa(p.Feature.TargetUBR),
		}, ""
	default:
		return patchtypes.InventoryItem{}, ""
	}
}
