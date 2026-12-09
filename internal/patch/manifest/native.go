package manifest

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Native-source packages.
//
// Some updates are best installed by the operating system's own update
// channel rather than from a payload this deployment holds: "upgrade openssl
// to 3.0.2-0ubuntu1.15 from the configured repositories", "refresh the snap
// to revision 2917", "install KB5043080 from WSUS", "flash this Thunderbolt
// controller to 1.2.3 with fwupd". The endpoint fetches these from the
// vendor's own source (vendor-first; the server never downloads a payload
// for the fleet), and the source's own signature scheme protects the bytes:
// apt and dnf repository signatures, snap assertions, flatpak's signed OSTree
// commits, Microsoft's signed update content through the Windows Update
// Agent, and the LVFS signatures fwupd checks.
//
// A native package therefore has no file: no name, size or SHA-256. What the
// signed patch ticket binds instead is the exact source, name and pinned
// version in this block, so a ticket for "openssl=3.0.2-0ubuntu1.15" cannot
// be replayed into "openssl=whatever-the-repo-has-today". Native packages are
// created by the server (an operator approving a repository update), never
// carried in a .pmb bundle: ValidateSchema does not accept the kind.

// KindNative is a package installed from the OS's own update source.
const KindNative = "native"

// Native sources.
const (
	NativeApt     = "apt"
	NativeDnf     = "dnf"
	NativeYum     = "yum"
	NativeZypper  = "zypper"
	NativeSnap    = "snap"
	NativeFlatpak = "flatpak"
	// NativeWindowsUpdate is WSUS or Microsoft Update, whichever the device's
	// Windows Update Agent is configured for, installed through the WUA API.
	NativeWindowsUpdate = "windows_update"
	NativeFwupd         = "fwupd"
)

// Native names what to install and the exact version to pin.
type Native struct {
	Source string `json:"source"`
	// Name is the package (apt, dnf, yum, zypper), the snap, the flatpak
	// application id, the Windows Update update id (a GUID), or the fwupd
	// device id (40 hex characters).
	Name string `json:"name"`
	// Version is pinned exactly: the package version for the repository
	// managers, the snap revision, the flatpak commit, the firmware version
	// for fwupd. Windows Update pins by update id and KB instead (Package.KB).
	Version string `json:"version,omitempty"`
	// Channel is a snap's tracking channel (optional; the revision is pinned
	// either way). Remote is the flatpak remote (optional).
	Channel string `json:"channel,omitempty"`
	Remote  string `json:"remote,omitempty"`
	// VendorRecovery (fwupd only): the device's vendor declares a recovery
	// path for a failed flash. Without it the agent flashes only a device
	// that itself reports a recovery path (dual-image).
	VendorRecovery bool `json:"vendor_recovery,omitempty"`
}

var (
	nativeVersionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+~:_-]{0,127}$`)
	snapNameRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	snapRevisionRe  = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
	snapChannelRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9./-]{0,63}$`)
	flatpakAppRe    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*(\.[A-Za-z_][A-Za-z0-9_-]*){2,}$`)
	flatpakCommitRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
	flatpakRemoteRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	wuUpdateIDRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	fwupdDeviceRe   = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// NativeOS is the operating system a native source belongs to ("" for an
// unknown source).
func NativeOS(source string) string {
	switch source {
	case NativeApt, NativeDnf, NativeYum, NativeZypper, NativeSnap, NativeFlatpak, NativeFwupd:
		return "linux"
	case NativeWindowsUpdate:
		return "windows"
	}
	return ""
}

// IsRepoManager is a source that upgrades a system package from the
// configured repositories.
func IsRepoManager(source string) bool {
	switch source {
	case NativeApt, NativeDnf, NativeYum, NativeZypper:
		return true
	}
	return false
}

// ValidateNative checks a native package: the block, the pinned version, no
// payload file, and the OS. Every value here reaches a package manager's
// argument list on the endpoint (never a shell), so each is held to a strict
// shape: a leading "-" could otherwise be read as an option.
func ValidateNative(p Package) error {
	var errs []string
	add := func(f string, a ...any) { errs = append(errs, fmt.Sprintf(f, a...)) }
	if p.Kind != KindNative {
		add("kind must be %s", KindNative)
	}
	n := p.Native
	if n == nil {
		return errors.New("native packages need a native block")
	}
	if p.File != (FileRef{}) {
		add("a native package has no payload file; the endpoint installs from the source itself")
	}
	if !idRe.MatchString(p.PackageID) {
		add("package_id invalid")
	}
	if !severities[p.Severity] {
		add("severity invalid")
	}
	switch {
	case IsRepoManager(n.Source):
		if !pkgNameRe.MatchString(n.Name) {
			add("native.name must be a package name like openssl")
		}
		if !nativeVersionRe.MatchString(n.Version) {
			add("native.version must be the exact package version like 3.0.2-0ubuntu1.15")
		}
		if p.PackageName != n.Name {
			add("package_name must equal native.name")
		}
	case n.Source == NativeSnap:
		if !snapNameRe.MatchString(n.Name) {
			add("native.name must be a snap name")
		}
		if !snapRevisionRe.MatchString(n.Version) {
			add("native.version must be the snap revision to pin, like 2917")
		}
		if n.Channel != "" && !snapChannelRe.MatchString(n.Channel) {
			add("native.channel invalid")
		}
	case n.Source == NativeFlatpak:
		if !flatpakAppRe.MatchString(n.Name) || len(n.Name) > 255 {
			add("native.name must be a flatpak application id like org.mozilla.firefox")
		}
		if !flatpakCommitRe.MatchString(n.Version) {
			add("native.version must be the full 64-character flatpak commit to pin")
		}
		if n.Remote != "" && !flatpakRemoteRe.MatchString(n.Remote) {
			add("native.remote invalid")
		}
	case n.Source == NativeWindowsUpdate:
		if !wuUpdateIDRe.MatchString(n.Name) {
			add("native.name must be the Windows Update update id (a GUID)")
		}
		// Verification reads the installed-update list by KB; an update with
		// no KB (a driver, a definition update) could not be proven installed.
		if !kbRe.MatchString(p.KB) {
			add("kb must look like KB1234567: Windows Update installs are verified by KB")
		}
	case n.Source == NativeFwupd:
		if !fwupdDeviceRe.MatchString(n.Name) {
			add("native.name must be the fwupd device id (40 hex characters)")
		}
		if !versionRe.MatchString(n.Version) {
			add("native.version must be the firmware version to install, like 1.4.2")
		}
	default:
		add("native.source must be apt, dnf, yum, zypper, snap, flatpak, windows_update or fwupd")
	}
	if want := NativeOS(n.Source); want != "" && p.Applicability.OS != want {
		add("native source %s requires applicability.os %s", n.Source, want)
	}
	if n.VendorRecovery && n.Source != NativeFwupd {
		add("native.vendor_recovery is only for fwupd firmware")
	}
	if (n.Channel != "" && n.Source != NativeSnap) || (n.Remote != "" && n.Source != NativeFlatpak) {
		add("native.channel is only for snap and native.remote only for flatpak")
	}
	if p.Exe != nil || p.Archive != nil || p.Portable != nil || p.Msix != nil || p.Driver != nil || p.Firmware != nil || p.Feature != nil {
		add("a native package carries no installer block")
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

// nativeRecovery is what undoes a native install, in the patch record's
// terms. The agent rolls none of them back itself.
func nativeRecovery(n *Native) Recovery {
	if n == nil {
		return Recovery{Method: RecoveryNone}
	}
	switch {
	case IsRepoManager(n.Source):
		return Recovery{Method: RecoveryReinstallPrevious, Limitations: "Pin the previous version again from the same repositories (a new native package at that version), while the repository still offers it. The agent does not downgrade on its own."}
	case n.Source == NativeSnap:
		return Recovery{Method: RecoveryNone, Limitations: "snap revert on the device returns to the previous revision while snapd keeps it; the agent does not revert."}
	case n.Source == NativeFlatpak:
		return Recovery{Method: RecoveryReinstallPrevious, Limitations: "Pin the previous commit again (a new native package), while the remote still has it."}
	case n.Source == NativeWindowsUpdate:
		return Recovery{Method: RecoveryNone, Limitations: "Windows can remove some updates from Settings > Update history; the agent does not uninstall Windows Update installs."}
	case n.Source == NativeFwupd:
		if n.VendorRecovery {
			return Recovery{Method: RecoveryVendor, Limitations: "Only the device vendor's recovery restores the previous firmware. The agent does not roll firmware back."}
		}
		return Recovery{Method: RecoveryVendor, Limitations: "The device keeps a second firmware image (dual-image) it falls back to after a failed flash; the agent does not roll firmware back."}
	}
	return Recovery{Method: RecoveryNone}
}
