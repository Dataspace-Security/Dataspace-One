//go:build windows

package appcontrol

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows/registry"

	"github.com/dataspace-security/dssone/internal/agent/sysroot"
	"github.com/dataspace-security/dssone/internal/protocol"
)

// Applying the generated policy. Every PowerShell call takes its file paths
// from the environment, never from the script text.

func powershell(ctx context.Context, script string, env ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	ps := filepath.Join(sysroot.Path(), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command", script) // #nosec G204 -- fixed scripts; paths in the environment
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func windowsEdition() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	v, _, _ := k.GetStringValue("EditionID")
	return v
}

func clip(s string) string {
	if len(s) > 500 {
		return s[:500]
	}
	return s
}

func syncNative(ctx context.Context, n *NativeManager, s *protocol.AppControlSettings) *protocol.NativePolicyStatus {
	want := ""
	if s != nil && s.WindowsNative != protocol.WindowsNativeOff {
		want = s.WindowsNative
		if want == protocol.WindowsNativeAuto {
			want = NativeWDAC
			if AppLockerEdition(windowsEdition()) {
				want = NativeAppLocker
			}
		}
		if want == NativeAppLocker && !AppLockerEdition(windowsEdition()) {
			return n.set(&protocol.NativePolicyStatus{Kind: NativeAppLocker, State: "unsupported",
				Detail: "This Windows edition does not enforce AppLocker (Enterprise, Education and Server do). Choose automatic to use WDAC."})
		}
	}
	// Switched off, or switched to the other kind: remove what we applied.
	if n.st.Kind != "" && n.st.Kind != want {
		removeNative(ctx, n.st.Kind, n.Dir)
		n.st = nativeState{}
		n.save()
		if want == "" {
			return &protocol.NativePolicyStatus{State: "removed"}
		}
	}
	if want == "" {
		return nil
	}
	mode := protocol.AppControlAudit
	if s.Mode == protocol.AppControlEnforce {
		mode = protocol.AppControlEnforce
	}
	var pol NativePolicy
	if want == NativeAppLocker {
		pol = AppLockerPolicyFor(s)
	} else {
		var err error
		pol, err = WDACPolicyFor(s, n.st.Version+1)
		if err != nil {
			return n.set(&protocol.NativePolicyStatus{Kind: NativeWDAC, Mode: mode, State: "unsupported", Detail: err.Error()})
		}
	}
	if pol.Hash == n.st.Hash && n.st.Status != nil && n.st.Status.State != "error" {
		return n.st.Status
	}
	st := &protocol.NativePolicyStatus{Kind: pol.Kind, Mode: mode, NotExpressed: pol.NotExpressed}
	xmlPath := filepath.Join(n.Dir, "appcontrol-"+pol.Kind+".xml")
	if err := os.WriteFile(xmlPath, pol.XML, 0o600); err != nil {
		st.State, st.Detail = "error", clip(err.Error())
		return n.set(st)
	}
	if pol.Kind == NativeAppLocker {
		cur, err := powershell(ctx, `Get-AppLockerPolicy -Local -Xml`)
		if err == nil && !OwnsAppLockerPolicy(cur) {
			st.State = "conflict"
			st.Detail = "This device already has a local AppLocker policy that DSS One did not write; it was left as it is."
			return n.set(st)
		}
		if out, err := powershell(ctx, `Set-AppLockerPolicy -XmlPolicy $env:DSS_XML -ErrorAction Stop`, "DSS_XML="+xmlPath); err != nil {
			st.State, st.Detail = "error", clip(out)
			return n.set(st)
		}
		st.State = "applied"
		if out, err := powershell(ctx, `Start-Service AppIDSvc -ErrorAction Stop; (Get-Service AppIDSvc).Status.ToString()`); err != nil || !strings.Contains(out, "Running") {
			st.Detail = "The Application Identity service is not running, so Windows will not act on the AppLocker policy until it is (set it to start automatically by Group Policy)."
		}
	} else {
		bin := filepath.Join(n.Dir, "appcontrol-wdac.cip")
		if out, err := powershell(ctx, `ConvertFrom-CIPolicy -XmlFilePath $env:DSS_XML -BinaryFilePath $env:DSS_BIN -ErrorAction Stop | Out-Null`,
			"DSS_XML="+xmlPath, "DSS_BIN="+bin); err != nil {
			st.State, st.Detail = "error", clip(out)
			return n.set(st)
		}
		citool := filepath.Join(sysroot.Path(), `System32\CiTool.exe`)
		if _, err := os.Stat(citool); err == nil {
			out, err := exec.CommandContext(ctx, citool, "--update-policy", bin, "-json").CombinedOutput() // #nosec G204 -- the policy file this agent wrote
			if err != nil {
				st.State, st.Detail = "error", clip(string(out))
				return n.set(st)
			}
			st.State = "applied"
		} else {
			// Before Windows 11 22H2 there is no CiTool: a policy in the
			// Active folder takes effect at the next restart.
			dst := filepath.Join(sysroot.Path(), `System32\CodeIntegrity\CiPolicies\Active`, WDACPolicyID+".cip")
			b, err := os.ReadFile(bin)
			if err == nil {
				err = os.WriteFile(dst, b, 0o644)
			}
			if err != nil {
				st.State, st.Detail = "error", clip(err.Error())
				return n.set(st)
			}
			st.State, st.Detail = "pending_restart", "The WDAC policy takes effect at the next restart (no CiTool on this Windows version)."
		}
		n.st.Version++
	}
	n.st.Kind, n.st.Hash = pol.Kind, pol.Hash
	return n.set(st)
}

func (n *NativeManager) set(st *protocol.NativePolicyStatus) *protocol.NativePolicyStatus {
	n.st.Status = st
	n.save()
	return st
}

func removeNative(ctx context.Context, kind, dir string) {
	switch kind {
	case NativeAppLocker:
		cur, err := powershell(ctx, `Get-AppLockerPolicy -Local -Xml`)
		if err != nil || !OwnsAppLockerPolicy(cur) {
			return
		}
		p := filepath.Join(dir, "appcontrol-applocker-empty.xml")
		if os.WriteFile(p, []byte(EmptyAppLockerPolicy), 0o600) == nil {
			_, _ = powershell(ctx, `Set-AppLockerPolicy -XmlPolicy $env:DSS_XML`, "DSS_XML="+p)
		}
	case NativeWDAC:
		citool := filepath.Join(sysroot.Path(), `System32\CiTool.exe`)
		if _, err := os.Stat(citool); err == nil {
			_ = exec.CommandContext(ctx, citool, "--remove-policy", WDACPolicyID, "-json").Run() // #nosec G204 -- fixed id
		}
		_ = os.Remove(filepath.Join(sysroot.Path(), `System32\CodeIntegrity\CiPolicies\Active`, WDACPolicyID+".cip"))
	}
}
