package osbaseline

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/dataspace-security/dssone/internal/agent/sysroot"
)

// NativeHost is the real machine.
type NativeHost struct{}

// OS is "windows", "linux" or "macos".
func (NativeHost) OS() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

func (NativeHost) LookPath(name string) error {
	if filepath.IsAbs(name) {
		_, err := os.Stat(name)
		return err
	}
	_, err := exec.LookPath(name)
	return err
}

func (NativeHost) Run(ctx context.Context, name string, args ...string) ([]byte, int, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed programs from checks.go; arguments are constants or validated numbers, no shell
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out.Bytes(), ee.ExitCode(), err
	}
	return out.Bytes(), 0, err
}

func (NativeHost) PowerShell(ctx context.Context, script string, env ...string) ([]byte, error) {
	if runtime.GOOS != "windows" {
		return nil, errors.New("PowerShell checks run on Windows only")
	}
	exe := filepath.Join(sysroot.Path(), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", // #nosec G204 -- constant scripts from checks.go; inputs arrive in the environment
		"[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; "+script)
	cmd.Env = append(os.Environ(), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, errors.New("powershell: " + err.Error() + ": " + strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

func (NativeHost) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

// WriteFile writes a configuration drop-in readable by the service that
// reads it (sshd, pam), owned by root, atomically.
func (NativeHost) WriteFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- a root-owned folder that sshd and PAM must be able to read
		return err
	}
	tmp := path + ".dssone-tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil { // #nosec G306 -- a configuration file sshd/pam must read; no secrets
		return err
	}
	return os.Rename(tmp, path)
}

func (NativeHost) Remove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (NativeHost) Glob(pattern string) ([]string, error) { return filepath.Glob(pattern) }
