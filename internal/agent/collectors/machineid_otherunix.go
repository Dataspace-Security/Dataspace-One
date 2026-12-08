//go:build !windows && !linux && !darwin

package collectors

func osInstallID() string  { return readTrimmed("/etc/hostid") }
func hardwareUUID() string { return "" }
