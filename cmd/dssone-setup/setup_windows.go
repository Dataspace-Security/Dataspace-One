//go:build windows

package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/dataspace-security/dssone/internal/agent/config"
	"github.com/dataspace-security/dssone/internal/enrolcode"
	"github.com/dataspace-security/dssone/internal/installtag"
)

const title = "DSS ONE setup"

func main() {
	if err := run(); err != nil {
		message(err.Error(), windows.MB_ICONERROR)
		os.Exit(1)
	}
}

func run() error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	code := findCode(self)
	if code == "" {
		return errors.New("This installer does not say which organisation to join.\n\n" +
			"Download it again from the link your IT team sent, or from your organisation's " +
			"DSS ONE console (Devices → Add devices), and run that file.")
	}
	if !windows.GetCurrentProcessToken().IsElevated() {
		// Ask Windows for administrator rights: run this same file again,
		// elevated. It finds the same code in itself.
		return elevate(self)
	}
	server, _, err := enrolcode.Decode(code)
	if err != nil {
		return fmt.Errorf("This installer's organisation code is damaged (%v).\n\nDownload it again.", err)
	}
	host := server
	if u, err := url.Parse(server); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	if !confirm("Install the DSS ONE agent on this computer?\n\n" +
		"It will be protected and managed by your organisation through " + host + ".") {
		return nil
	}
	msi, cleanup, err := extractMSI()
	if err != nil {
		return err
	}
	defer cleanup()
	logPath := filepath.Join(filepath.Dir(msi), "install.log")
	// /passive: Windows Installer's own progress bar, no questions.
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "msiexec.exe"),
		"/i", msi, "TOKEN="+code, "/passive", "/norestart", "/l*v", logPath) // #nosec G204 -- fixed msiexec, our own extracted MSI and a validated code
	err = cmd.Run()
	exit := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		exit = ee.ExitCode()
	} else if err != nil {
		return fmt.Errorf("Windows Installer could not be started: %v", err)
	}
	switch exit {
	case 0:
		message("DSS ONE is installed and this computer is connected to your organisation.", windows.MB_ICONINFORMATION)
		return nil
	case 3010, 1641:
		message("DSS ONE is installed. Restart this computer to finish.", windows.MB_ICONINFORMATION)
		return nil
	case 1602:
		return nil // the person cancelled in Windows Installer
	}
	reason := ""
	if b, rerr := os.ReadFile(filepath.Join(config.SystemDataDir(), "install-error.txt")); rerr == nil {
		reason = "\n\n" + strings.TrimSpace(string(b))
	}
	keep := filepath.Join(os.TempDir(), "DSSOneSetup-install.log")
	_ = copyFile(logPath, keep)
	return fmt.Errorf("DSS ONE could not be installed (Windows Installer error %d).%s\n\nThe installer log is at %s.", exit, reason, keep)
}

// findCode looks in the file itself (stamped by the server), then in the
// download record Windows keeps beside it, then in its name.
func findCode(path string) string {
	if f, err := os.Open(path); err == nil {
		defer f.Close()
		if fi, err := f.Stat(); err == nil {
			n := int64(installtag.TailSize)
			if fi.Size() < n {
				n = fi.Size()
			}
			buf := make([]byte, n)
			if _, err := f.ReadAt(buf, fi.Size()-n); err == nil || errors.Is(err, io.EOF) {
				if c := installtag.Find(buf); c != "" {
					return c
				}
			}
		}
	}
	if b, err := os.ReadFile(path + ":Zone.Identifier"); err == nil {
		if c := installtag.CodeIn(b); c != "" {
			return c
		}
	}
	return installtag.CodeIn([]byte(filepath.Base(path)))
}

func elevate(self string) error {
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(self)
	err := windows.ShellExecute(0, verb, file, nil, nil, windows.SW_SHOWNORMAL)
	if errors.Is(err, windows.ERROR_CANCELLED) {
		return errors.New("DSS ONE needs administrator permission to install. Run the file again and choose Yes.")
	}
	return err
}

// extractMSI writes the embedded MSI to a new private folder.
func extractMSI() (string, func(), error) {
	var name string
	_ = fs.WalkDir(payload, "payload", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(strings.ToLower(p), ".msi") {
			name = p
		}
		return nil
	})
	if name == "" {
		return "", nil, errors.New("This setup was built without the agent package. Download it again from your organisation's console.")
	}
	dir, err := os.MkdirTemp("", "DSSOneSetup-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	src, err := payload.Open(name)
	if err != nil {
		cleanup()
		return "", nil, err
	}
	defer src.Close()
	dst := filepath.Join(dir, "DataspaceOneAgent.msi")
	out, err := os.Create(dst) // #nosec G304 -- our own new temporary folder
	if err != nil {
		cleanup()
		return "", nil, err
	}
	if _, err := io.Copy(out, src); err != nil {
		out.Close()
		cleanup()
		return "", nil, err
	}
	if err := out.Close(); err != nil {
		cleanup()
		return "", nil, err
	}
	return dst, cleanup, nil
}

func copyFile(src, dst string) error {
	b, err := os.ReadFile(src) // #nosec G304 -- the installer log this setup asked for
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o600)
}

func message(text string, icon uint32) {
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(text)
	_, _ = windows.MessageBox(0, m, t, windows.MB_OK|icon|windows.MB_SETFOREGROUND)
}

func confirm(text string) bool {
	t, _ := syscall.UTF16PtrFromString(title)
	m, _ := syscall.UTF16PtrFromString(text)
	r, _ := windows.MessageBox(0, m, t, windows.MB_OKCANCEL|windows.MB_ICONQUESTION|windows.MB_SETFOREGROUND)
	return r == 1 // IDOK
}
