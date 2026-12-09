//go:build windows

package collectors

import (
	"syscall"

	"golang.org/x/sys/windows"
)

// The clipboard as dssone-session uses it, from inside the person's own
// session (internal/sessionhelper). The service in session 0 cannot reach
// that clipboard at all; see ClipboardCollector.Run.

var procEmptyClipboard = user32.NewProc("EmptyClipboard")

// ClipboardSequence is the session's clipboard change counter.
func ClipboardSequence() uint32 { return clipboardSequence() }

// ReadClipboardText is the clipboard's text, up to 1 MB.
func ReadClipboardText() ([]byte, bool) { return readClipboardText() }

// ForegroundProcess is the executable that has input focus.
func ForegroundProcess() string { return foregroundProcessName() }

// ClearClipboardIf empties the clipboard only if it still holds the copy
// made at seq: something copied since is the person's newer work and is left
// alone. The sequence is checked with the clipboard open, so nothing can be
// copied in between. Held for the two calls only.
func ClearClipboardIf(seq uint32) bool {
	opened := false
	for attempt := 0; attempt < 20; attempt++ {
		if r, _, _ := syscall.SyscallN(procOpenClipboard.Addr(), 0); r != 0 {
			opened = true
			break
		}
		windows.SleepEx(10, false)
	}
	if !opened {
		return false
	}
	defer syscall.SyscallN(procCloseClipboard.Addr())
	if clipboardSequence() != seq {
		return false
	}
	r, _, _ := syscall.SyscallN(procEmptyClipboard.Addr())
	return r != 0
}

// inServiceSession reports whether this process runs in session 0, where
// services live and no person's clipboard is.
func inServiceSession() bool {
	var sid uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sid); err != nil {
		return false
	}
	return sid == 0
}
