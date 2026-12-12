//go:build windows

package avinventory

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// psTimeout bounds one PowerShell query; start-up is most of it.
const psTimeout = 30 * time.Second

// System is this machine's probes. Every one only reads: a service's
// status, Security Center's list, Defender's preferences.
//
// Verification status: compiled and vetted for windows; the parsers are
// tested on every platform, and CI's Windows coexistence job runs the probes
// against a real Defender (.github/workflows/ci.yml, av-coexistence).
func System() Probes {
	return Probes{
		Service: func(name string) (bool, bool) {
			// Ask for query rights only: mgr's OpenService requests
			// SERVICE_ALL_ACCESS, which even an administrator is refused on
			// a protected service such as WinDefend, so the product read as
			// not installed.
			m, err := mgr.Connect()
			if err != nil {
				return false, false
			}
			defer m.Disconnect()
			n, err := windows.UTF16PtrFromString(name)
			if err != nil {
				return false, false
			}
			h, err := windows.OpenService(m.Handle, n, windows.SERVICE_QUERY_STATUS)
			if err != nil {
				return false, false
			}
			s := &mgr.Service{Name: name, Handle: h}
			defer s.Close()
			st, err := s.Query()
			if err != nil {
				return true, false
			}
			return true, st.State == svc.Running
		},
		Exists: func(p string) bool { _, err := os.Stat(p); return err == nil },
		SecurityCenter: func(ctx context.Context) []SecurityCenterProduct {
			out, err := powershell(ctx, `Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | Select-Object displayName,productState | ConvertTo-Json -Compress`)
			if err != nil {
				return nil // a server SKU has no Security Center
			}
			return ParseSecurityCenter(out)
		},
		Defender: func(ctx context.Context) (DefenderState, error) {
			out, err := powershell(ctx, `$p = Get-MpPreference -ErrorAction Stop; $s = Get-MpComputerStatus -ErrorAction SilentlyContinue; `+
				`[pscustomobject]@{ExclusionPath=$p.ExclusionPath; ExclusionProcess=$p.ExclusionProcess; Mode=$(if ($s) { $s.AMRunningMode } else { '' })} | ConvertTo-Json -Compress`)
			if err != nil {
				return DefenderState{}, err
			}
			return ParseDefender(out)
		},
	}
}

func powershell(ctx context.Context, script string) ([]byte, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	// The full path, never a PATH lookup: the agent runs as SYSTEM.
	exe := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	ctx, cancel := context.WithTimeout(ctx, psTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd.Output()
}
