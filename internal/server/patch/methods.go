package patch

import (
	"strings"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
)

// CatalogueMethods is how a catalogue row is found, installed, and checked.
// Recovery is "none" when this agent does not keep a copy to put back.
// An empty Verify means a high-impact row cannot be approved.
type CatalogueMethods struct {
	Discovery string `json:"discovery"`
	Deploy    string `json:"deploy"`
	Verify    string `json:"verify"`
	Recovery  string `json:"recovery"`
	// Reboot is the package's reboot requirement: none, may, always or
	// unknown (the signed manifest's, or unknown for a schema 1 package).
	Reboot string `json:"reboot"`
}

const (
	verifyNotExit     = " The installer's exit code is not the check."
	recoveryNone      = "none"
	recoveryUninstall = "The vendor uninstall, then the version read back. A version string alone is not a copy."
	recoveryImage     = "A copy of the image read before the write. The write does not start when the hardware returns none. Rolled back only when the identity read afterwards matches."
	recoveryVendor    = "The vendor updater's own recovery (declared in the signed manifest). The agent records the BIOS version it read before running it; it does not hold an image and does not roll firmware back."
)

// catalogueMethods names how every catalogue row is found, installed and
// checked. BIOS, motherboard firmware and GPU firmware have an empty check.
func catalogueMethods(p Package) (CatalogueMethods, bool) {
	m, ok := catalogueMethodsOf(p)
	m.Reboot = p.Reboot
	if m.Reboot == "" {
		m.Reboot = manifest.RebootUnknown
	}
	return m, ok
}

func catalogueMethodsOf(p Package) (CatalogueMethods, bool) {
	if firmwareExcluded(p) {
		return CatalogueMethods{
			Discovery: "BIOS, motherboard firmware and GPU firmware are not read back by this agent.",
			Deploy:    "Not installed from this catalogue.",
			Verify:    "",
			Recovery:  recoveryNone,
		}, true
	}
	if strings.EqualFold(p.Kind, "configuration") {
		return CatalogueMethods{
			Discovery: "This is a configuration change, not an installed package. Software inventory does not list it.",
			Deploy:    "Not a software installer.",
			Verify:    "",
			Recovery:  recoveryNone,
		}, true
	}
	m := CatalogueMethods{Recovery: recoveryOf(p)}
	if p.Kind == manifest.KindNative && p.Native != nil {
		nativeMethods(p, &m)
		return m, true
	}
	switch strings.ToLower(p.Kind) {
	case "driver":
		m.Discovery = "The driver store, by INF name and driver version."
		m.Deploy = "pnputil /add-driver /install"
		m.Verify = "The inventory item of kind driver has the same INF name, at the package version or later." + verifyNotExit
	case "firmware":
		m.Discovery = "The BIOS version and model the device reports (bios, bios:<model>), read from SMBIOS through the registry."
		m.Deploy = "The vendor command, only when the manifest declares vendor recovery and only on the model the detect id names; it is written at the next restart. This agent does not flash a UEFI capsule itself."
		m.Verify = "The firmware identity read afterwards equals the identity in the package, at the package version or later." + verifyNotExit
	case "feature":
		m.Discovery = "The OS build the device reports."
		m.Deploy = "The Windows setup payload."
		m.Verify = "The reported OS build equals the target build." + verifyNotExit
	case "msu":
		m.Discovery = "The installed-update list, by KB."
		m.Deploy = "wusa."
		m.Verify = "The KB is in the installed-update list." + verifyNotExit
	case "msi":
		m.Discovery = "The Windows uninstall inventory, by product code and version."
		m.Deploy = "msiexec."
		m.Verify = "The product code and version are read from that inventory." + verifyNotExit
	case "exe":
		m.Discovery = "The Windows uninstall inventory, by display name and version."
		m.Deploy = "The vendor executable."
		m.Verify = "The display name and version are read from that inventory." + verifyNotExit
	case "deb", "rpm", "apk", "pacman":
		m.Discovery = "The Linux package list (dpkg, rpm, apk or pacman name and version)."
		m.Deploy = "The package's own installer."
		m.Verify = "The package name and version are read from that list." + verifyNotExit
	case "pkg":
		m.Discovery = "The macOS package receipt."
		m.Deploy = "The macOS installer."
		m.Verify = "The receipt name and version are read back." + verifyNotExit
	case "portable":
		m.Discovery = "The version recorded for the folder this agent wrote."
		m.Deploy = "Copy the payload into place."
		m.Verify = "The recorded version is read back." + verifyNotExit
	case "msix", "appx":
		m.Discovery = "The installed app identity."
		m.Deploy = "The app package installer."
		m.Verify = "The app identity is read from the installed app list." + verifyNotExit
	default:
		if p.KB != "" {
			m.Discovery = "The installed-update list, by KB."
			m.Deploy = "The package installer."
			m.Verify = "The KB is in the installed-update list." + verifyNotExit
		}
	}
	if runtimeName(p) != "" && m.Verify != "" {
		m.Discovery = "Windows uninstall registry (DisplayName and DisplayVersion), or the Linux package list (dpkg or rpm name and version)."
	}
	return m, true
}

func recoveryOf(p Package) string {
	// Rule 6: a recovery the signed manifest declares is what the row says,
	// with its limitations, even when it is "none".
	if p.RecoveryDeclared {
		return declaredRecoveryText(p.Recovery)
	}
	switch strings.ToLower(p.Kind) {
	case "firmware":
		if p.Firmware != nil && p.Firmware.VendorRecovery {
			return recoveryVendor
		}
		return recoveryImage
	case "configuration":
		return recoveryNone
	}
	mp := manifest.Package{
		Kind: p.Kind, Exe: p.Exe, Portable: p.Portable, Msix: p.Msix,
	}
	if mp.RollbackSupported() {
		return recoveryUninstall
	}
	return recoveryNone
}

// declaredRecoveryText is a declared recovery as one line: the method in
// words, then its limitations. "none" stays exactly "none" so the rows that
// test for it keep working.
func declaredRecoveryText(r manifest.Recovery) string {
	var s string
	switch r.Method {
	case manifest.RecoveryNone:
		s = recoveryNone
	case manifest.RecoveryUninstall:
		s = "Declared: uninstall."
	case manifest.RecoveryReinstallPrevious:
		s = "Declared: install the previous version again."
	case manifest.RecoveryVendor:
		s = "Declared: the vendor's own recovery procedure."
	case manifest.RecoveryReimage:
		s = "Declared: restore the machine from an image."
	default:
		s = "Declared: unknown. Nothing is assumed."
	}
	if r.Limitations != "" && s != recoveryNone {
		s += " " + r.Limitations
	}
	return s
}

func runtimeName(p Package) string {
	s := strings.ToLower(p.Title + " " + p.PackageName + " " + p.ProductCode)
	switch {
	case strings.Contains(s, ".net") || strings.Contains(s, "dotnet"):
		return ".NET runtime"
	case strings.Contains(s, "openjdk") || strings.Contains(s, "jre") || strings.Contains(s, "jdk"):
		return "Java runtime"
	case strings.Contains(s, "visual c++") || strings.Contains(s, "vc_redist"):
		return "Visual C++ runtime"
	case strings.Contains(s, "python"):
		return "Python runtime"
	case strings.Contains(s, "node.js") || strings.Contains(s, "nodejs"):
		return "Node.js runtime"
	default:
		return ""
	}
}

// firmwareExcluded reports a title this item does not catalogue: BIOS,
// motherboard firmware, or GPU firmware. A driver INF is not one of these.
func firmwareExcluded(p Package) bool {
	if p.Kind == manifest.KindNative {
		// fwupd firmware is read back from fwupd by device id and version.
		return false
	}
	s := strings.ToLower(p.Title + " " + p.Kind + " " + p.PackageName)
	for _, w := range []string{"bios", "uefi", "motherboard", "gpu firmware", "graphics firmware"} {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// highImpact is a package whose approval must name a check: a critical or
// important severity, a security or critical classification, or a driver,
// firmware or feature package.
func highImpact(p Package) bool {
	switch strings.ToLower(strings.TrimSpace(p.Severity)) {
	case "critical", "important":
		return true
	}
	switch strings.ToLower(strings.TrimSpace(p.Classification)) {
	case ClassCritical, ClassSecurity:
		return true
	}
	switch strings.ToLower(p.Kind) {
	case "driver", "firmware", "feature":
		return true
	}
	return false
}

// refuseCatalogue blocks approval of a row this catalogue does not verify.
func refuseCatalogue(p Package) error {
	if firmwareExcluded(p) {
		return errf(ErrInvalid, "BIOS, motherboard firmware and GPU firmware are not catalogue rows")
	}
	m, _ := catalogueMethods(p)
	if highImpact(p) && m.Verify == "" {
		return errf(ErrInvalid, "approval needs a verification method")
	}
	return nil
}
