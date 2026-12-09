package acquire

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// HostSignatureResult describes a platform-native signature/notarization check.
type HostSignatureResult struct {
	Supported  bool   `json:"supported"`
	Valid      bool   `json:"valid"`
	Signed     bool   `json:"signed"`
	Notarized  bool   `json:"notarized"`
	Signer     string `json:"signer,omitempty"`
	Thumbprint string `json:"thumbprint,omitempty"`
	Detail     string `json:"detail"`
}

// commandRunner executes a host tool with optional environment variables.
type commandRunner func(ctx context.Context, env []string, name string, args ...string) ([]byte, error)

func execHostCommand(ctx context.Context, env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) // #nosec G204 -- fixed platform signature tools with a downloaded file's path
	if len(env) > 0 {
		cmd.Env = append(cmd.Environ(), env...)
	}
	return cmd.CombinedOutput()
}

// VerifyMacOSPackage checks Apple Developer ID signatures and notarization on
// macOS hosts using pkgutil / spctl / xcrun stapler (G-23).
func VerifyMacOSPackage(ctx context.Context, path string) HostSignatureResult {
	return verifyMacOSPackageWith(ctx, runtime.GOOS, execHostCommand, path)
}

func verifyMacOSPackageWith(ctx context.Context, goos string, run commandRunner, path string) HostSignatureResult {
	if goos != "darwin" {
		return HostSignatureResult{
			Supported: false,
			Detail:    fmt.Sprintf("macOS Developer ID & notarization check requires a darwin host (current: %s)", goos),
		}
	}
	ext := strings.ToLower(filepath.Ext(path))
	res := HostSignatureResult{Supported: true}
	switch ext {
	case ".pkg", ".mpkg":
		out, err := run(ctx, nil, "pkgutil", "--check-signature", path)
		signer := extractDeveloperID(string(out))
		if err != nil {
			res.Detail = fmt.Sprintf("pkgutil signature check failed: %v (%s)", err, strings.TrimSpace(string(out)))
			return res
		}
		res.Signed = true
		res.Signer = signer

		spOut, spErr := run(ctx, nil, "spctl", "-a", "-vv", "-t", "install", path)
		if spErr != nil {
			res.Detail = fmt.Sprintf("spctl rejected installer: %v (%s)", spErr, strings.TrimSpace(string(spOut)))
			return res
		}
		if _, stErr := run(ctx, nil, "xcrun", "stapler", "validate", path); stErr == nil {
			res.Notarized = true
		} else if strings.Contains(strings.ToLower(string(spOut)), "notarized") {
			res.Notarized = true
		}
		res.Valid = res.Signed && res.Notarized
		if !res.Notarized {
			res.Detail = "signed with Developer ID but Apple notarization ticket is missing or invalid"
			return res
		}
		res.Detail = fmt.Sprintf("Developer ID valid (%s) and notarized", res.Signer)
		return res
	case ".dmg", ".app":
		out, err := run(ctx, nil, "codesign", "--verify", "--deep", "--strict", path)
		if err != nil {
			res.Detail = fmt.Sprintf("codesign verification failed: %v (%s)", err, strings.TrimSpace(string(out)))
			return res
		}
		res.Signed = true
		spOut, spErr := run(ctx, nil, "spctl", "-a", "-vv", "-t", "open", "--context", "context:primary-signature", path)
		if spErr == nil {
			res.Notarized = strings.Contains(strings.ToLower(string(spOut)), "notarized") || strings.Contains(strings.ToLower(string(spOut)), "accepted")
			res.Signer = extractDeveloperID(string(spOut))
		}
		res.Valid = spErr == nil
		res.Detail = strings.TrimSpace(string(spOut))
		return res
	default:
		res.Supported = false
		res.Detail = fmt.Sprintf("no macOS Developer ID verifier for %s", ext)
		return res
	}
}

func extractDeveloperID(out string) string {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.Contains(line, "Developer ID") {
			return line
		}
		if strings.HasPrefix(line, "origin=") {
			return strings.TrimPrefix(line, "origin=")
		}
	}
	return ""
}

const psMSIXVerifyScript = `$s = Get-AuthenticodeSignature -LiteralPath $env:PM_PKG; [pscustomobject]@{ status = $s.Status.ToString(); subject = if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { "" }; thumbprint = if ($s.SignerCertificate) { $s.SignerCertificate.Thumbprint } else { "" }; message = $s.StatusMessage } | ConvertTo-Json -Compress`

type psAuthenticodeOut struct {
	Status     string `json:"status"`
	Subject    string `json:"subject"`
	Thumbprint string `json:"thumbprint"`
	Message    string `json:"message"`
}

// VerifyMSIXSignature runs PowerShell Get-AuthenticodeSignature on Windows
// hosts and optionally enforces a signer thumbprint pin (G-24).
func VerifyMSIXSignature(ctx context.Context, path string, pinnedThumbprints []string) HostSignatureResult {
	return verifyMSIXSignatureWith(ctx, runtime.GOOS, execHostCommand, path, pinnedThumbprints)
}

func verifyMSIXSignatureWith(ctx context.Context, goos string, run commandRunner, path string, pinnedThumbprints []string) HostSignatureResult {
	if goos != "windows" {
		return HostSignatureResult{
			Supported: false,
			Detail:    fmt.Sprintf("MSIX PowerShell Authenticode check requires a windows host (current: %s)", goos),
		}
	}
	out, err := run(ctx, []string{"PM_PKG=" + path}, "powershell", "-NoProfile", "-NonInteractive", "-Command", psMSIXVerifyScript)
	if err != nil {
		return HostSignatureResult{
			Supported: true,
			Detail:    fmt.Sprintf("powershell Get-AuthenticodeSignature failed: %v (%s)", err, strings.TrimSpace(string(out))),
		}
	}
	var parsed psAuthenticodeOut
	if err := json.Unmarshal(out, &parsed); err != nil {
		return HostSignatureResult{
			Supported: true,
			Detail:    fmt.Sprintf("parse Get-AuthenticodeSignature output: %v", err),
		}
	}
	res := HostSignatureResult{
		Supported:  true,
		Signed:     !strings.EqualFold(parsed.Status, "NotSigned"),
		Signer:     parsed.Subject,
		Thumbprint: strings.ToUpper(strings.TrimSpace(parsed.Thumbprint)),
	}
	if !strings.EqualFold(parsed.Status, "Valid") {
		res.Detail = fmt.Sprintf("MSIX signature status %s: %s", parsed.Status, parsed.Message)
		return res
	}
	if len(pinnedThumbprints) > 0 {
		matched := false
		for _, p := range pinnedThumbprints {
			if strings.EqualFold(strings.TrimSpace(p), res.Thumbprint) {
				matched = true
				break
			}
		}
		if !matched {
			res.Detail = fmt.Sprintf("MSIX signer thumbprint %s is not in pinned signer list", res.Thumbprint)
			return res
		}
	}
	res.Valid = true
	res.Detail = fmt.Sprintf("MSIX Authenticode valid (%s, thumbprint %s)", res.Signer, res.Thumbprint)
	return res
}
