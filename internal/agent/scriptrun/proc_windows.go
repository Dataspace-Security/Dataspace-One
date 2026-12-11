//go:build windows

package scriptrun

import (
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"

	"github.com/dataspace-security/dssone/internal/agent/sysroot"
)

// createNoWindow keeps a console window from appearing on the desktop of
// whoever is signed in.
const createNoWindow = 0x08000000

func prepare(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
}

// killTree stops the script and everything it started. taskkill /T walks
// the process tree; Kill is the fallback for the script itself.
func killTree(cmd *exec.Cmd) error {
	if cmd.Process == nil {
		return nil
	}
	root := sysroot.Path()
	if root == "" {
		root = `C:\Windows`
	}
	tk := exec.Command(filepath.Join(root, "System32", "taskkill.exe"), "/T", "/F", "/PID", strconv.Itoa(cmd.Process.Pid))
	tk.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	if err := tk.Run(); err != nil {
		return cmd.Process.Kill()
	}
	return nil
}
