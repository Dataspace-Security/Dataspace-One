# Real-hardware validation plan

> **PLAN ONLY -- NOTHING HERE HAS BEEN EXECUTED.**
> Every document and script under `docs/validation/` was written on a host with no Go
> toolchain, no Windows or macOS test machine, no WDK and no Xcode. No test case below has
> been run, no script has been executed, and no result has been recorded. Treat every
> expected result as a hypothesis to be confirmed, not as a description of observed behaviour.

## Purpose

Stages 1-5 of Dataspace One were written and committed without ever being compiled or run
(see [../AGENT.md](../AGENT.md#verification-status) and
[../ENTERPRISE_SAAS_PLAN.md](../ENTERPRISE_SAAS_PLAN.md) Stage 5). This plan is the work a lab
team performs, after CI is green, to find out whether the agent, the MSI, the DLP channels,
Linux fanotify enforcement and the two-phase patch install actually behave on real machines.

| Document | Covers |
| --- | --- |
| [WINDOWS_LAB_PLAN.md](WINDOWS_LAB_PLAN.md) | MSI install/repair/upgrade/uninstall, enrollment, every DLP channel, two-phase patch install with the Install/Defer prompt, self-upgrade, key rotation, offline, certificate renewal |
| [MACOS_LAB_PLAN.md](MACOS_LAB_PLAN.md) | Install, Endpoint Security entitlement absence, enrollment, reachable channels, patch prompt absence, uninstall |
| [LINUX_ENFORCEMENT_LAB.md](LINUX_ENFORCEMENT_LAB.md) | fanotify enforcement: distro matrix, capabilities, deny/allow, watchdog, kill -9, fail-closed, hot-plug, latency, rollout gate |
| [FAILURE_INJECTION.md](FAILURE_INJECTION.md) | Control-plane, TLS, clock, disk, spool, patch, signature, object store, SIEM and DB failures |
| [RESULTS_TEMPLATE.md](RESULTS_TEMPLATE.md) | How a run is recorded |
| [scripts/README.md](scripts/README.md) | Never-executed smoke scripts (PowerShell and bash) |

## Lab topology

- **Windows**: one domain-joined and one standalone VM each of Windows 10 22H2 and Windows 11
  23H2/24H2 (four VMs), plus one physical Windows 11 machine for USB and print (VM USB
  pass-through hides the hardware serial path that `internal/agent/collectors/usbid_windows.go`
  walks).
- **macOS**: macOS 14 and macOS 15 on Apple silicon; one Intel Mac if available.
- **Linux**: one VM per row of the matrix in [LINUX_ENFORCEMENT_LAB.md](LINUX_ENFORCEMENT_LAB.md)
  (Ubuntu 22.04, Ubuntu 24.04, RHEL 9, Debian 12) with root access and USB pass-through.
- **Control plane**: a staging deployment (`deploy/production`) with a dedicated test tenant,
  a fresh enrollment token, patch distribution enabled and object storage configured. Never a
  customer tenant.
- **Fixtures**: a test USB stick (known VID/PID/serial), an SMB share and an NFS export, a
  test Outlook mailbox and a Gmail test account, one physical and one virtual (PDF) printer,
  Chrome and Edge with the extension from `web/extension` installed, an AI assistant test
  account, a SIEM sink you can stop.
- **Snapshots**: every VM has a clean snapshot taken before the first install. Revert after
  each destructive case.

## Roles

| Role | Responsibility |
| --- | --- |
| Test lead | Owns the run, signs the results file, decides pass/fail on ambiguous cases |
| Endpoint operator | Executes the cases on the VMs, collects evidence |
| Control-plane operator | Staging deployment, tokens, policies, patch deployments, key rotation, failure injection on the server side |
| Reviewer | A second person who reads evidence for every FAIL and every case marked "pass with notes" |

## Evidence rules

- Every case records: screenshot of the user-visible effect (or its absence), the agent log
  excerpt with timestamps, the console view (device page, incident, patch target state), and
  any Windows Event Log entries (Service Control Manager 7036/7045 for service start and
  install, MsiInstaller 1033/1034/11707/11724 for MSI results).
- Agent logs come from the agent's stderr / service log and from `dssone-agent status`.
  The data directory is `config.DefaultDataDir()`: `C:\ProgramData\Dataspace\DLP` on Windows,
  the root user's config dir plus `dataspace-dlp` on macOS/Linux (fallback
  `/var/lib/dataspace-dlp`).
- Never collect real personal data. Test content is synthetic only (see
  [scripts/README.md](scripts/README.md) for how the Aadhaar-style canary is generated).
- Evidence files are named `<case-id>_<host>_<n>.<ext>` and stored with the results file.

## Recording results

Copy [RESULTS_TEMPLATE.md](RESULTS_TEMPLATE.md) to `results/<date>-<build>.md` in the lab
evidence store (not in this repository), fill one row per case ID, and attach the JSON
files the smoke scripts write under `%TEMP%` / `$TMPDIR`.

## Entry criteria

1. CI is green on the commit under test: build, `go vet` for windows/darwin/linux, the full
   test command, `gofmt -l .` empty, `bash -n` and `Invoke-ScriptAnalyzer` on these scripts.
2. A release build exists from `scripts/build-release.sh` and an MSI from `scripts/build-msi.sh`,
   with the commit recorded.
3. The staging control plane passes `dssone-server -verify` (the resilience preflight).
4. Every VM is at its clean snapshot.

## Exit criteria

- Every case has a PASS, FAIL, SKIP or BLOCKED entry with evidence.
- Every FAIL has an issue filed and a reviewer sign-off.
- No FAIL in the "must pass" set: MSI install, enrollment, heartbeat, uninstall residue,
  two-phase patch install (stage, prompt, deadline, rollback), corrupted staged patch refused,
  bad policy signature refused, Linux deny/allow and kill -9 auto-allow.

## What a pass does and does not prove

A pass proves that the build under test behaved as expected on those OS builds, with that
hardware, in that lab, on that day. It does **not** prove:

- **Windows or macOS kernel enforcement.** No minifilter, WFP callout or Endpoint Security
  extension exists in working form ([../ENFORCEMENT_SHIMS.md](../ENFORCEMENT_SHIMS.md)). On those
  platforms every enforce-mode case is **detect-only until the minifilter / ES extension is
  built and signed**.
- Write-to-USB blocking on Linux: fanotify cannot judge it
  ([../ENFORCEMENT_LINUX.md](../ENFORCEMENT_LINUX.md)).
- Behaviour at fleet scale, under real user load, or against a determined local administrator.
- Any compliance certification, or that the product "passes a bank security review".
