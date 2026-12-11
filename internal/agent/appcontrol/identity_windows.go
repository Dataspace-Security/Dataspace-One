//go:build windows

package appcontrol

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/dataspace-security/dssone/internal/agent/sysroot"
)

// lookupIdentity reads the Authenticode signature (embedded or catalog)
// through Get-AuthenticodeSignature, which verifies the chain. Only a Valid
// signature names a publisher. The path goes in the environment, never into
// the script text.
func lookupIdentity(exe string) Identity {
	ctx, cancel := context.WithTimeout(context.Background(), identityTimeout*3)
	defer cancel()
	ps := filepath.Join(sysroot.Path(), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-Command",
		`$s = Get-AuthenticodeSignature -LiteralPath $env:DSS_EXE; `+
			`[Console]::Out.WriteLine([string]$s.Status); `+
			`[Console]::Out.WriteLine([string]$s.SignerCertificate.Subject); `+
			`[Console]::Out.WriteLine([string]$s.SignerCertificate.Thumbprint)`) // #nosec G204 -- fixed script; the path is in the environment
	cmd.Env = append(os.Environ(), "DSS_EXE="+exe)
	out, err := cmd.Output()
	if err != nil {
		return Identity{}
	}
	return ParseAuthenticode(string(out))
}
