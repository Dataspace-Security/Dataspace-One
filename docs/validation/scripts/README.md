# Validation smoke scripts

> **NEVER EXECUTED. Written without a test machine. Run only in a lab VM you can discard.**
> None of these scripts has been run, linted or syntax-checked: the host they were written
> on has no PowerShell ScriptAnalyzer, no Windows/macOS/Linux test machine and no agent build.
> CI's first job for them is `bash -n` and `Invoke-ScriptAnalyzer` (see below).

| Script | Plan | Platform |
| --- | --- | --- |
| [windows/Smoke-Windows.ps1](windows/Smoke-Windows.ps1) | [../WINDOWS_LAB_PLAN.md](../WINDOWS_LAB_PLAN.md) | Windows 10/11, elevated PowerShell 5.1 or 7 |
| [windows/Inject-Failures.ps1](windows/Inject-Failures.ps1) | [../FAILURE_INJECTION.md](../FAILURE_INJECTION.md) | Windows 10/11, elevated |
| [macos/smoke-macos.sh](macos/smoke-macos.sh) | [../MACOS_LAB_PLAN.md](../MACOS_LAB_PLAN.md) | macOS 14/15, sudo, system bash 3.2 |
| [linux/smoke-fanotify.sh](linux/smoke-fanotify.sh) | [../LINUX_ENFORCEMENT_LAB.md](../LINUX_ENFORCEMENT_LAB.md) | Ubuntu/RHEL/Debian, root, systemd |

## Safety rules every script follows

- **Dry run by default.** Without `-Confirm` (PowerShell) or `--confirm` (bash) a script only
  prints `DRY-RUN would: ...` for each state-changing step and records the test as SKIP.
- Install, uninstall, firewall, clock, disk fill, file corruption, printing, writing to USB or
  shares, and signalling the agent (stop, SIGSTOP, SIGKILL) all require the confirm flag.
- `Test-Uninstall` runs only when named explicitly (`-Only Test-Uninstall -Confirm`).
- No secrets in the scripts. The enrollment token comes from `-EnrollToken` / `--token` or
  the `DLP_ENROLLMENT_TOKEN` environment variable, and is redacted from printed commands.
- PowerShell: `Set-StrictMode -Version Latest` and `$ErrorActionPreference = 'Stop'`.
  Bash: `set -euo pipefail` and quoted variables.
- Results: one `PASS|FAIL|SKIP <test> <detail>` line per check, plus a JSON file under
  `$env:TEMP` / `${TMPDIR:-/tmp}`. A script PASS covers only the narrow local check; the
  lab case in the plan (console state, evidence) is the record.

## Test data

The canary is a synthetic Aadhaar-style number: the Verhoeff check digit computed for the
payload `23456789012`, the same synthetic payload `internal/detection/validate_test.go`
(`synthAadhaar`) and `engine_test.go` use, with the "Aadhaar Number:" context term. The
repository holds no static testdata file of identifiers (by design: no real Aadhaar value
belongs in it), so the scripts compute the digit with the algorithm in
`internal/detection/validate.go` rather than reading a file. It is not a real identifier.

## Prerequisites

- A green CI run on the commit under test and builds from `scripts/build-release.sh` /
  `scripts/build-msi.sh`.
- A staging control plane and a test tenant with an enrollment token; policies for the
  canary published by the control-plane operator (monitor first, then enforce).
- Windows: elevated shell; `-MsiPath`; for channel tests `-UsbDrive` (physical host),
  `-SharePath`, `-WatchedDir`; a default printer.
- macOS: sudo; `--agent` path to the `dssone-agent` binary; `--server`.
- Linux: root; the agent installed as `DataspaceDLPAgent` in enforce mode with
  `CAP_SYS_ADMIN`; a real USB stick (`--usb-mount`) or NFS/CIFS mount (`--share-mount`). A
  loop device or tmpfs is not classified removable by the enforcer and is used only as a
  negative control.

## CI checks (not run here)

```bash
bash -n docs/validation/scripts/linux/smoke-fanotify.sh
bash -n docs/validation/scripts/macos/smoke-macos.sh
bash -n scripts/restore-drill.sh
```

```powershell
Invoke-ScriptAnalyzer -Path docs/validation/scripts/windows -Recurse -Severity Warning,Error
```
