//go:build windows

package devicefacts

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/collectors"
	"golang.org/x/sys/windows"
)

// Verification status: compiled and vetted for windows (make vet-windows);
// the parsers these feed are tested on every platform. The calls themselves
// have not been run on Windows hardware by this change.

func nativeProbes() Probes {
	return Probes{
		User:       consoleUser,
		IP:         localIP,
		Encryption: systemDriveBitLocker,
		Disk:       systemDriveSpace,
	}
}

func systemDrive() string {
	d := os.Getenv("SystemDrive")
	if len(d) != 2 || d[1] != ':' {
		d = "C:"
	}
	return d
}

// consoleUser is the account signed in at the physical console: the user
// token of the active console session, as DOMAIN\name. Needs SYSTEM, which
// the agent service runs as; a per-user install gets nothing.
func consoleUser() string {
	id := windows.WTSGetActiveConsoleSessionId()
	if id == 0xFFFFFFFF || id == 0 {
		return ""
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(id, &tok); err != nil {
		return ""
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return ""
	}
	account, domain, _, err := tu.User.Sid.LookupAccount("")
	if err != nil || account == "" {
		return ""
	}
	if domain != "" {
		return domain + `\` + account
	}
	return account
}

func systemDriveBitLocker() (string, string) {
	script, ok := collectors.BitLockerQuery(systemDrive())
	if !ok {
		return "", ""
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return "", ""
	}
	// The full path, never a PATH lookup: the agent runs as SYSTEM.
	exe := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.Output()
	if err != nil {
		return "", ""
	}
	return windowsEncryption(out)
}

func systemDriveSpace() (int64, int64, bool) {
	root, err := windows.UTF16PtrFromString(systemDrive() + `\`)
	if err != nil {
		return 0, 0, false
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(root, &avail, &total, &free); err != nil {
		return 0, 0, false
	}
	return int64(avail), int64(total), true
}
