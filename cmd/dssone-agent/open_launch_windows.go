//go:build windows

package main

import (
	"golang.org/x/sys/windows"
)

// launchFile opens path in its usual application, as a double-click would.
func launchFile(path string) error {
	verb, _ := windows.UTF16PtrFromString("open")
	file, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL)
}

// showOpenError puts the reason in a window: a double-clicked file has no
// console to print to.
func showOpenError(err error) {
	title, _ := windows.UTF16PtrFromString("DSS ONE could not open this file")
	text, _ := windows.UTF16PtrFromString(err.Error())
	_, _ = windows.MessageBox(0, text, title, windows.MB_OK|windows.MB_ICONWARNING)
}
