//go:build !windows

package appcontrol

// Removable: on Linux and macOS removable media mount under /media,
// /run/media, /mnt or /Volumes, which Portable already covers.
func Removable(string) bool { return false }
