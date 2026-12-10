//go:build windows

package appcontrol

import (
	"golang.org/x/sys/windows"
)

// Removable reports a path on a removable drive (a USB stick, an SD card).
func Removable(exe string) bool {
	if len(exe) < 3 || exe[1] != ':' {
		return false
	}
	root, err := windows.UTF16PtrFromString(exe[:2] + `\`)
	if err != nil {
		return false
	}
	return windows.GetDriveType(root) == windows.DRIVE_REMOVABLE
}
