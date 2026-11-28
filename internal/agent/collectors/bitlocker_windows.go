//go:build windows

package collectors

import (
	"context"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// bitLockerTimeout bounds one query. PowerShell's start-up is most of it;
// a volume is asked once, when it is first seen, never per file.
const bitLockerTimeout = 15 * time.Second

// bitLockerEncrypted asks Windows whether a drive letter is a BitLocker (To
// Go) volume with protection on: true, false, or nil when it cannot tell --
// the query failed, timed out, or PowerShell is not where Windows puts it.
//
// Verification status: compiled and vetted for windows; the parser it
// feeds (ParseBitLockerCIM) is tested on every platform against the
// output's shape. The query itself has not been executed on Windows
// hardware, the same status as the rest of this package's Windows code
// (docs/AGENT.md#verification-status). A failure is unknown, which a rule
// allowing writes only to encrypted drives treats as not encrypted.
func bitLockerEncrypted(letter string) *bool {
	script, ok := BitLockerQuery(letter)
	if !ok {
		return nil
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil
	}
	// The full path, never a PATH lookup: the agent runs as SYSTEM and must
	// not start whatever a user put earlier on the search path.
	exe := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")

	ctx, cancel := context.WithTimeout(context.Background(), bitLockerTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return ParseBitLockerCIM(out)
}
