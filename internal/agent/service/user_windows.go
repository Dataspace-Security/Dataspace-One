//go:build windows

package service

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/dataspace-security/dssone/internal/agent/instance"
)

// A per-user install on Windows: no service (creating one needs an
// administrator), but a value under the user's Run key, which Windows starts at
// every sign-in, and a start right now.
//
// The Run entry points at dssone-agentw.exe when it sits beside the agent: the
// same program built as a windowed application, so starting it at sign-in opens
// no console window. (The javaw / pythonw arrangement.) Without it the console
// build is used and a window shows while the agent runs.
//
// Not a scheduled task: a logon-triggered task needs an administrator to
// create, which is the thing this mode exists to do without.
//
// Exercised on Windows only by CI. See docs/AGENT.md#verification-status.

const (
	runKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	runValue   = "DataspaceOneAgent"
	// WindowlessName is the windowed build of the agent, started at sign-in.
	WindowlessName = "dssone-agentw.exe"
)

// startCheck is how long a freshly started agent must stay up for the install
// to count it as running. An agent that exits at once (a bad state directory,
// a second copy) does so well within it.
const startCheck = 5 * time.Second

func backgroundExecutable(exe string) string {
	w := filepath.Join(filepath.Dir(exe), WindowlessName)
	if _, err := os.Stat(w); err == nil {
		return w
	}
	return exe
}

// RunEntry is the command line written under the Run key.
func (d Definition) RunEntry() (string, error) {
	if err := d.Validate(); err != nil {
		return "", err
	}
	args := d.Args()
	args[0] = backgroundExecutable(d.Executable)
	return windows.ComposeCommandLine(args), nil
}

func installUser(d Definition) error {
	entry, err := d.RunEntry()
	if err != nil {
		return err
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("service: open HKCU\\%s: %w", runKeyPath, err)
	}
	defer k.Close()
	if err := k.SetStringValue(runValue, entry); err != nil {
		return fmt.Errorf("service: write HKCU\\%s\\%s: %w", runKeyPath, runValue, err)
	}

	if instance.Held(d.DataDir) {
		// A re-run of the installer: the agent is already up.
		return nil
	}
	args := d.Args()
	cmd := exec.Command(backgroundExecutable(d.Executable), args[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP,
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("service: start the agent: %w", err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	select {
	case err := <-exited:
		return fmt.Errorf("service: the agent exited as soon as it started (%v); "+
			"see agent.log in %s, or run `dssone-agent run -data-dir %s` in this window", err, d.DataDir, d.DataDir)
	case <-time.After(startCheck):
		return nil
	}
}

func uninstallUser(dataDir string) error {
	if k, err := registry.OpenKey(registry.CURRENT_USER, runKeyPath, registry.SET_VALUE); err == nil {
		err := k.DeleteValue(runValue)
		k.Close()
		if err != nil && !errors.Is(err, registry.ErrNotExist) {
			return fmt.Errorf("service: remove HKCU\\%s\\%s: %w", runKeyPath, runValue, err)
		}
	}
	pid := instance.PID(dataDir)
	if pid == 0 {
		return nil
	}
	return stopAgent(uint32(pid))
}

// stopAgent ends the running per-user agent, after checking the process really
// is one: a PID is reused once its process is gone, and the lock only says an
// agent held it when the file was read.
func stopAgent(pid uint32) error {
	h, err := windows.OpenProcess(windows.PROCESS_TERMINATE|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, pid)
	if err != nil {
		return nil // already gone
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return fmt.Errorf("service: identify process %d: %w", pid, err)
	}
	switch strings.ToLower(filepath.Base(windows.UTF16ToString(buf[:n]))) {
	case "dssone-agent.exe", strings.ToLower(WindowlessName):
	default:
		return nil // not ours any more
	}
	if err := windows.TerminateProcess(h, 0); err != nil {
		return fmt.Errorf("service: stop the agent (process %d): %w", pid, err)
	}
	_, _ = windows.WaitForSingleObject(h, 10_000)
	return nil
}
