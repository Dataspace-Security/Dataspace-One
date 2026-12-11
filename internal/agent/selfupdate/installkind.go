package selfupdate

import (
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/dataspace-security/dssone/internal/agentversion"
)

// DetectPackage reports how the running agent was installed: the package
// kind (agentversion.PackageDeb, PackageRPM, PackageMSI, PackagePkg) when a
// package put exe where it is, "" for a plain binary (the one-line installer,
// `dssone-agent install`, or a copy by hand). Cheap: a few file and registry
// reads, no programs run.
func DetectPackage(goos, exe string) string {
	if exe == "" {
		return ""
	}
	switch goos {
	case "linux":
		return linuxPackage(filepath.Clean(exe))
	case "windows":
		if msiInstalled() {
			return agentversion.PackageMSI
		}
	case "darwin":
		if path.Clean(filepath.ToSlash(exe)) == pkgExe && fileExists(pkgReceipt) {
			return agentversion.PackagePkg
		}
	}
	return ""
}

// rpmDBDirs are where an rpm database lives (Fedora 36+ and SUSE moved it to
// /usr/lib/sysimage/rpm). Variables so a test can point them elsewhere.
var rpmDBDirs = []string{"/var/lib/rpm", "/usr/lib/sysimage/rpm"}

// linuxPackage is "deb" when dpkg lists exe for the agent's package, "rpm"
// for an exe in a directory only a package manager uses on a machine with an
// rpm database, and "" otherwise. A binary in /usr/bin that neither knows is
// left to the plain binary path, which refuses it with the reason (the unit
// keeps /usr/bin read-only).
func linuxPackage(exe string) string {
	if dpkgOwns(exe) {
		return agentversion.PackageDeb
	}
	if !InManagedDir(exe) {
		return ""
	}
	for _, d := range rpmDBDirs {
		if fileExists(d) {
			return agentversion.PackageRPM
		}
	}
	return ""
}

// The macOS .pkg (scripts/build-macos-pkg.sh) installs the agent here and
// leaves this receipt.
var (
	pkgExe     = "/usr/local/bin/dssone-agent"
	pkgReceipt = "/var/db/receipts/com.dataspace.dlp.agent.pkg.plist"
)

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// msiUpgradeCode is the agent MSI's UpgradeCode (deploy/msi/
// dataspace-dlp-agent.wxs), the same for every version.
const msiUpgradeCode = "9D7C3B21-5E4A-4C77-9C2E-1B8F6A0D4E52"

// PackedGUID is a GUID in the form Windows Installer names its registry keys
// by (HKLM\SOFTWARE\Classes\Installer\UpgradeCodes\<packed>): the first
// three groups reversed, then each byte of the last two with its hex digits
// swapped. "" for anything that is not a GUID.
func PackedGUID(guid string) string {
	g := strings.ToUpper(strings.Trim(guid, "{}"))
	parts := strings.Split(g, "-")
	if len(parts) != 5 || len(parts[0]) != 8 || len(parts[1]) != 4 || len(parts[2]) != 4 ||
		len(parts[3]) != 4 || len(parts[4]) != 12 {
		return ""
	}
	for _, r := range strings.Join(parts, "") {
		if !strings.ContainsRune("0123456789ABCDEF", r) {
			return ""
		}
	}
	rev := func(s string) string {
		b := []byte(s)
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		return string(b)
	}
	swap := func(s string) string {
		b := []byte(s)
		for i := 0; i+1 < len(b); i += 2 {
			b[i], b[i+1] = b[i+1], b[i]
		}
		return string(b)
	}
	return rev(parts[0]) + rev(parts[1]) + rev(parts[2]) + swap(parts[3]) + swap(parts[4])
}
