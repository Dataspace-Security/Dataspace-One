//go:build windows

package agent

import (
	"syscall"
	"unsafe"
)

var procSHQueryUserNotificationState = syscall.NewLazyDLL("shell32.dll").NewProc("SHQueryUserNotificationState")

// QUERY_USER_NOTIFICATION_STATE values that mean "do not interrupt".
const (
	qunsBusy               = 2 // a full-screen app is running
	qunsRunningD3DFullScrn = 3 // a full-screen Direct3D app (a game, a video call in full screen)
	qunsPresentationMode   = 4 // the user turned on presentation mode
	qunsQuietTime          = 6 // the first hour after a new user's sign-in, or Focus
)

// windowsBusy asks the shell. Called from the service it answers for the
// session the call runs in; the session helper is the place that sees the
// person's own desktop, and until it relays the answer this check sees a
// presentation-mode switch or a full-screen app only where the agent runs in
// the interactive session (a per-user install).
func windowsBusy() (bool, string) {
	if procSHQueryUserNotificationState.Find() != nil {
		return false, ""
	}
	var state int32
	r, _, _ := procSHQueryUserNotificationState.Call(uintptr(unsafe.Pointer(&state)))
	if r != 0 { // S_OK is 0
		return false, ""
	}
	switch state {
	case qunsBusy, qunsRunningD3DFullScrn:
		return true, "a full-screen app is running (a presentation or a call)"
	case qunsPresentationMode:
		return true, "presentation mode is on"
	case qunsQuietTime:
		return true, "Windows says this is quiet time"
	}
	return false, ""
}
