package manifest

import (
	"regexp"
	"strings"
)

// Windows channels beyond the cumulative update and the app installer.
//
// A driver is an INF the agent adds with pnputil; the payload is the INF
// alone or a zip of the driver folder (INF, .sys, .cat). Firmware is a vendor
// command: the payload is that command, and Args are its switches. This
// agent does not flash a UEFI capsule itself. A feature upgrade is a
// Windows setup payload (a new OS build), detected by the build the
// device reports afterwards.
const (
	KindDriver   = "driver"
	KindFirmware = "firmware"
	KindFeature  = "feature"
)

// Driver names the INF pnputil publishes. Detection matches inventory
// items of kind "driver" on this name.
type Driver struct {
	InfName string `json:"inf_name"`
}

// Firmware is the vendor's own installer. Args is required. An empty
// command is rejected so a blob is never handed to a firmware flasher
// this agent does not have.
type Firmware struct {
	Args []string `json:"args"`
	// DetectID is what the device reports (inventory kind "firmware")
	// after the vendor command has applied.
	DetectID string `json:"detect_id"`
	// VendorRecovery declares that the vendor's updater carries its own
	// recovery (a dual-bank or recovery-image BIOS update, as Dell, HP and
	// Lenovo updaters do), so the agent may run it without holding a copy of
	// the current image, which it cannot read. Without it firmware is
	// refused. It requires a model-scoped DetectID ("bios:<model>"), so a
	// package reaches only the model it was built for (P2).
	VendorRecovery bool `json:"vendor_recovery,omitempty"`
}

// FeatureUpgrade moves the device to TargetBuild. Args is the silent
// argv for the setup payload.
type FeatureUpgrade struct {
	TargetBuild int      `json:"target_build"`
	TargetUBR   int      `json:"target_ubr,omitempty"`
	Args        []string `json:"args"`
}

// AppRepair is a per-app repair command. Args is passed to the payload
// with no shell. MSI packages that omit it keep msiexec /fa.
type AppRepair struct {
	Args []string `json:"args,omitempty"`
}

func validateArgv(args []string, pfx string, add func(string, ...any)) {
	if len(args) > maxSilentArgs {
		add("%s: at most %d arguments", pfx, maxSilentArgs)
	}
	for _, a := range args {
		if !safeText(a, maxSilentArgLen) {
			add("%s entry %q invalid", pfx, a)
		}
	}
}

func validateDriver(p *Package, pfx string, add func(string, ...any)) {
	if p.Driver == nil || !infNameRe.MatchString(p.Driver.InfName) {
		add("%s.driver.inf_name must look like netrtwlan.inf", pfx)
	}
	// P3: verification compares the driver version, so it must be known.
	if !versionRe.MatchString(p.Version) {
		add("%s: driver packages need the driver version like 10.0.1.2: the part of the INF's DriverVer after the date", pfx)
	}
	// A bare INF, or a zip of the driver folder (INF, .sys, .cat) that holds
	// driver.inf_name; the agent unpacks the zip before pnputil runs.
	if n := strings.ToLower(p.File.Name); !strings.HasSuffix(n, ".inf") && !strings.HasSuffix(n, ".zip") {
		add("%s.file.name must end in .inf or .zip for a driver", pfx)
	}
}

func validateFirmware(p *Package, pfx string, add func(string, ...any)) {
	if p.Firmware == nil || len(p.Firmware.Args) == 0 || !safeText(p.Firmware.DetectID, maxExeText) {
		add("%s: firmware needs args and detect_id; this agent does not flash UEFI itself", pfx)
		return
	}
	validateArgv(p.Firmware.Args, pfx+".firmware.args", add)
	if p.Firmware.VendorRecovery && !modelScopedBIOS(p.Firmware.DetectID) {
		add("%s.firmware.detect_id must name the model (bios:<model>, as the agent reports it) when vendor_recovery is set", pfx)
	}
	// P3: verification compares the firmware version, so it must be known.
	if !versionRe.MatchString(p.Version) {
		add("%s: firmware packages need the firmware version like 1.4.2", pfx)
	}
	if !strings.HasSuffix(strings.ToLower(p.File.Name), ".exe") {
		add("%s.file.name must be the vendor command (.exe)", pfx)
	}
}

func validateFeature(p *Package, pfx string, add func(string, ...any)) {
	if p.Feature == nil || p.Feature.TargetBuild < 10240 || p.Feature.TargetBuild > 300000 {
		add("%s.feature.target_build must be a Windows build number", pfx)
		return
	}
	if p.Feature.TargetUBR < 0 || p.Feature.TargetUBR > 1<<20 {
		add("%s.feature.target_ubr out of range", pfx)
	}
	if len(p.Feature.Args) == 0 {
		add("%s.feature.args required (the setup payload's silent switches)", pfx)
	}
	validateArgv(p.Feature.Args, pfx+".feature.args", add)
	if !strings.HasSuffix(strings.ToLower(p.File.Name), ".exe") {
		add("%s.file.name must be the setup command (.exe)", pfx)
	}
}

func validateAppRepair(p *Package, pfx string, add func(string, ...any)) {
	if p.Repair == nil {
		return
	}
	if len(p.Repair.Args) == 0 {
		add("%s.repair.args required when a repair block is present", pfx)
		return
	}
	validateArgv(p.Repair.Args, pfx+".repair.args", add)
}

// channelBlockMisuse rejects a channel block on the wrong kind.
func channelBlockMisuse(p *Package) error {
	if p.Driver != nil && p.Kind != KindDriver {
		return errChannel("driver")
	}
	if p.Firmware != nil && p.Kind != KindFirmware {
		return errChannel("firmware")
	}
	if p.Feature != nil && p.Kind != KindFeature {
		return errChannel("feature")
	}
	return nil
}

type channelError string

func errChannel(kind string) error { return channelError(kind + " block is only for kind " + kind) }

func (e channelError) Error() string { return string(e) }

// infNameRe is a published INF file name, not a path.
var infNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.inf$`)

// modelScopedBIOS: "bios:<model>", the per-model firmware id the Windows
// agent reports (SystemSKU or SystemProductName, lowercase).
func modelScopedBIOS(id string) bool {
	model, ok := strings.CutPrefix(strings.ToLower(strings.TrimSpace(id)), "bios:")
	return ok && strings.TrimSpace(model) != ""
}
