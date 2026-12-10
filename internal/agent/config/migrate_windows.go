//go:build windows

package config

import (
	"errors"
	"io/fs"

	"golang.org/x/sys/windows"
)

// crossDevice reports a rename refused because the two paths are on
// different volumes (ERROR_NOT_SAME_DEVICE).
func crossDevice(err error) bool { return errors.Is(err, windows.ERROR_NOT_SAME_DEVICE) }

// copyMeta gives the copy the original's access control list, protected or
// inheriting as the original's was: the data folder admits SYSTEM and
// Administrators only, and a copy that inherited ProgramData's ACL would let
// every user read the device's private key.
func copyMeta(src, dst string, _ fs.FileInfo) error {
	sd, err := windows.GetNamedSecurityInfo(src, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if ctl, _, err := sd.Control(); err == nil && ctl&windows.SE_DACL_PROTECTED != 0 {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(dst, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil)
}
