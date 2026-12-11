package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/agent/sysroot"
)

// systemRun runs one of the fixed programs the encryption and busy checks
// use, by absolute path, with a timeout. "powershell" runs a script with
// Windows PowerShell from %SystemRoot%.
func systemRun(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	if name == "powershell" {
		root := sysroot.Path()
		if root == "" {
			root = `C:\Windows`
		}
		ps := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		full := append([]string{"-NoProfile", "-NonInteractive", "-Command"}, args...)
		return exec.CommandContext(ctx, ps, full...).Output() // #nosec G204 -- fixed scripts from this package
	}
	path := name
	if !filepath.IsAbs(name) {
		var err error
		if path, err = findSystemTool(name); err != nil {
			return nil, err
		}
	}
	return exec.CommandContext(ctx, path, args...).Output() // #nosec G204 -- a fixed program from a system directory
}

// findSystemTool looks in the system directories only, never PATH.
func findSystemTool(name string) (string, error) {
	if strings.ContainsAny(name, `/\`) || runtime.GOOS == "windows" {
		return "", errors.New("not a system tool: " + name)
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New(name + " is not installed")
}

// SystemEncryption is this OS's encryption platform with the system runner.
func SystemEncryption() EncryptionPlatform { return NewEncryptionPlatform(runtime.GOOS, systemRun) }
