//go:build darwin

package collectors

import "golang.org/x/sys/unix"

// osInstallID is not separate on macOS: kern.uuid is the IOPlatformUUID,
// which is already per machine (and per VM).
func osInstallID() string { return "" }

// hardwareUUID is the IOPlatformUUID, read with sysctl rather than ioreg.
func hardwareUUID() string {
	u, err := unix.Sysctl("kern.uuid")
	if err != nil {
		return ""
	}
	return u
}
