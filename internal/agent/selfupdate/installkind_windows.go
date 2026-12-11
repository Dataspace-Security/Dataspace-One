//go:build windows

package selfupdate

import "golang.org/x/sys/windows/registry"

// msiInstalled reports whether the agent's MSI is registered on this
// machine: Windows Installer lists every installed product's UpgradeCode
// under HKLM\SOFTWARE\Classes\Installer\UpgradeCodes. A machine set up with
// the one-line installer runs the agent from the same folder but has no
// such key, and keeps updating by swapping the binary.
//
// Compiled for windows on every build; not run here (no Windows machine).
func msiInstalled() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE,
		`SOFTWARE\Classes\Installer\UpgradeCodes\`+PackedGUID(msiUpgradeCode),
		registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return false
	}
	k.Close()
	return true
}
