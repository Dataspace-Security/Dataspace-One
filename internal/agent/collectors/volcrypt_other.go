//go:build !windows && !darwin

package collectors

// volumeEncrypted is unknown here. Linux decides encryption from sysfs at
// open time instead (ProbeBlockDevice, used by the fanotify enforcer); the
// polling removable collector this would serve idles on Linux.
func volumeEncrypted(string) *bool { return nil }
