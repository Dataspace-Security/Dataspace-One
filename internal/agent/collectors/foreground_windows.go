//go:build windows

package collectors

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// foregroundExeNameMaxChars bounds the buffer QueryFullProcessImageName
// writes into. MAX_PATH (260) covers every ordinary installed executable;
// a path longer than that is not a normal desktop application and is not
// worth a second, growing call for.
const foregroundExeNameMaxChars = 260

// foregroundProcessName returns the base executable name (e.g. "ChatGPT.exe")
// of whichever window currently has input focus, or "" if it cannot be
// determined -- no window has focus, the owning process has already exited,
// or this process lacks the (ordinary, low) privilege QueryFullProcessImageName
// needs. "" is a "don't know", the same convention IsAIDesktopProcess already
// treats as never matching, not "the foreground is something else."
//
// PROCESS_QUERY_LIMITED_INFORMATION is the least-privileged access right that
// still permits QueryFullProcessImageName -- this agent only ever needs to
// read the foreground process's own name, never anything about its memory,
// threads, or handles, and asking for less than PROCESS_QUERY_INFORMATION
// is also what lets this succeed against a process running as a different,
// unprivileged user under the same desktop session.
func foregroundProcessName() string {
	hwnd := windows.GetForegroundWindow()
	if hwnd == 0 {
		return ""
	}

	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(hwnd, &pid); pid == 0 || err != nil {
		return ""
	}

	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(handle)

	buf := make([]uint16, foregroundExeNameMaxChars)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(handle, 0, &buf[0], &size); err != nil {
		return ""
	}

	return filepath.Base(windows.UTF16ToString(buf[:size]))
}
