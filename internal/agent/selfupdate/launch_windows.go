//go:build windows

package selfupdate

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/dataspace-security/dssone/internal/agent/sysroot"
)

// launchInstaller starts msiexec (WindowsInstallerCmdLine) as a detached
// process outside any job object the service is in, so it lives on when the
// MSI's StopServices stops the agent service. The service control manager
// does not end a stopped service's child processes.
//
// Compiled for windows on every build; not run here (no Windows machine).
func launchInstaller(j Job) error {
	root := sysroot.Path()
	if root == "" {
		root = `C:\Windows`
	}
	line, err := WindowsInstallerCmdLine(root, j)
	if err != nil {
		return err
	}
	start := func(flags uint32) error {
		cmd := exec.Command(root + `\System32\cmd.exe`) // #nosec G204 -- the system's cmd.exe; the line is built by WindowsInstallerCmdLine
		cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: line, HideWindow: true, CreationFlags: flags}
		if err := cmd.Start(); err != nil {
			return err
		}
		return cmd.Process.Release()
	}
	base := uint32(windows.DETACHED_PROCESS | windows.CREATE_NEW_PROCESS_GROUP)
	err = start(base | windows.CREATE_BREAKAWAY_FROM_JOB)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// In a job that does not allow breakaway: start inside it, which
		// still outlives the service unless the job kills on close.
		err = start(base)
	}
	if err != nil {
		return fmt.Errorf("selfupdate: could not start msiexec: %w", err)
	}
	return nil
}
