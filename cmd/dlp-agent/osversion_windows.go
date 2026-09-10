//go:build windows

package main

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// osVersion reports the running Windows build.
//
// Used for fleet reporting and, later, for deciding which collectors a device
// can run: the enforcement filter has different requirements on Server 2016
// than on Windows 11.
func osVersion() string {
	v := windows.RtlGetVersion()
	return fmt.Sprintf("%d.%d.%d", v.MajorVersion, v.MinorVersion, v.BuildNumber)
}
