# Linux enforcement lab (fanotify)

> **PLAN ONLY -- NOTHING HERE HAS BEEN EXECUTED.** Written without a Linux test machine and
> without a compiled agent. [scripts/linux/smoke-fanotify.sh](scripts/linux/smoke-fanotify.sh)
> has never been run.

What is under test is described in [../ENFORCEMENT_LINUX.md](../ENFORCEMENT_LINUX.md): a
user-mode fanotify `FAN_OPEN_PERM` enforcer (`internal/agent/verdict/fanotify_*.go`) that
gates opens of existing files on removable (`usb`, destination kind `removable`) and network
(`network_share`, destination kind `share`) mounts, using the shared `verdict.Server`
budget and counters. It cannot see open flags or copy destinations: **write-to-USB is not
covered** and no case below expects it to be.

## Matrix

| Distro | Kernel (as shipped) | Notes |
| --- | --- | --- |
| Ubuntu 22.04 | 5.15 | baseline |
| Ubuntu 24.04 | 6.8 | |
| RHEL 9 | 5.14 | SELinux enforcing; record any AVC denials |
| Debian 12 | 6.1 | |

On each: confirm `CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y` in `/boot/config-$(uname -r)`.

Agent install: `sudo dssone-agent install -server <url> -token <token>` writes
`/etc/systemd/system/DataspaceDLPAgent.service` and runs `systemctl enable --now
DataspaceDLPAgent` (`internal/agent/service/install_linux.go`). Policy mode must be `enforce`
or the enforcer never starts.

## Cases

| ID | Case | Steps | Expected | Script function |
| --- | --- | --- | --- | --- |
| LNX-001 | Capability present | Add a drop-in with `AmbientCapabilities=CAP_SYS_ADMIN` and `CapabilityBoundingSet=CAP_SYS_ADMIN` (or run as root); restart | Enforcer initialises; with a removable or network mount present, heartbeat `shim_healthy` true | `check_capability` |
| LNX-002 | Capability absent | Remove the capability (`CapabilityBoundingSet=` without it, non-root `User=`) | Log: "enforcement unavailable: needs CAP_SYS_ADMIN and a kernel with fanotify permission events; monitoring continues"; `ShimHealthy=false`; agent keeps monitoring and does not exit | `check_capability` |
| LNX-003 | Mount classification | Attach the test USB stick; mount an NFS export and a CIFS share; also a tmpfs | USB mount classified `usb`/`removable` (sysfs `removable==1` or `/usb` in the sysfs path); `nfs`/`nfs4`/`cifs`/`smb3` classified `network_share`/`share`; tmpfs and the system disk never marked | `fixture_mount` |
| LNX-004 | Deny | Block policy on `usb` for the canary label; `cat` the canary on the USB mount | `open()` fails with EPERM ("Operation not permitted"); event recorded with verdict block | `test_deny` |
| LNX-005 | Allow | Same mount, a non-matching file | Opens normally | `test_allow` |
| LNX-006 | Hard watchdog | `kill -STOP` the agent's main pid, then `cat` a canary on a marked mount; `kill -CONT` afterwards | `open()` proceeds within about 4.5 s (watchdog below the 5 s `ShimDeadline`); counted as a timeout after resume. If the whole process is stopped the watchdog goroutine stops too: record whether the open hangs until CONT, which would be a FAIL to report | `test_watchdog` |
| LNX-007 | Agent killed mid-flight | Start a loop of opens; `kill -9` the agent | Kernel allows pending and future opens once the fanotify group fd closes; no hung processes | `test_kill9` |
| LNX-008 | Fail-closed at budget only | Policy with `action.fail_closed: true` on a block verdict; slow the decider (stalled-decider test build, or a very large file that blows the 2 s budget) | Deny at the 2 s budget (`ReasonFailClosed`); without fail_closed the same expiry allows (`ReasonTimeout`); decider errors still allow | manual |
| LNX-009 | Own-pid guard | Trigger an agent inspection of a file on a marked mount (discovery scan or a file event) | Agent does not deadlock; its own opens are allowed | manual |
| LNX-010 | Hot-plug | Insert the USB stick after the agent started | Mount marked within 30 s (mountinfo rescan); `shim_healthy` flips true if it was the first marked mount | `fixture_mount` |
| LNX-011 | Latency | 1,000 opens of small files on a marked mount, with and without a matching policy | Compare with [../ARCHITECTURE.md](../ARCHITECTURE.md) section 4 budgets: cheap filter 1 ms, cached verdict 5 ms, inspection under 10 MB ~200 ms, 2 s decision budget; record p50/p95/p99 | `test_latency` |
| LNX-012 | Console and rollout gate | Mix of devices with and without the capability | Console device page shows `enforcement_capable` per device; rollout promotion gate counts only shim-attached devices | manual |
| LNX-013 | Monitor mode | Switch policy to monitor | Enforcer not started; nothing denied | manual |
| LNX-014 | Kill switch | Admin disables enforcement | Opens allowed (suppressed), still reported | manual |
| LNX-015 | Write-to-USB (negative) | Copy the canary from local disk to USB | **Expected: not blocked** (documented limitation). Recorded so nobody reads LNX-004 as covering writes | `test_write_not_covered` |
