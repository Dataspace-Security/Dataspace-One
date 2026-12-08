//go:build linux

package collectors

// osInstallID is systemd's per-install id, with the D-Bus copy as fallback.
func osInstallID() string {
	if id := readTrimmed("/etc/machine-id"); id != "" {
		return id
	}
	return readTrimmed("/var/lib/dbus/machine-id")
}

// hardwareUUID is the SMBIOS system UUID; readable by root, which the agent
// daemon is. Empty when the platform has none (some ARM boards).
func hardwareUUID() string {
	return readTrimmed("/sys/class/dmi/id/product_uuid")
}
