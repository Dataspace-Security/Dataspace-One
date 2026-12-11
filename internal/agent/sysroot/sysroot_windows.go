//go:build windows

package sysroot

import "golang.org/x/sys/windows"

func fallback() string {
	if d, err := windows.GetSystemWindowsDirectory(); err == nil && d != "" {
		return d
	}
	if d, err := windows.GetWindowsDirectory(); err == nil && d != "" {
		return d
	}
	return `C:\Windows`
}
