# Linux enforcement (fanotify, user mode)

**Status (December 2026):** first written on a host with no Go toolchain; it is now compiled,
vetted and unit-tested in CI (`internal/agent/verdict/fanotify_core_test.go`, and app
control's live Linux test). It is the enforcement path behind every Linux "enforce" cell in
[SUPPORT_MATRIX.md](SUPPORT_MATRIX.md). It has not been run on a customer fleet.

The Linux agent can block file opens in user mode, with no kernel module, using fanotify
permission events (`FAN_OPEN_PERM`, optionally `FAN_ACCESS_PERM`). It reuses the same
`verdict.Server` as the Windows shim, so it shares the Decider, the 2 s decision budget, the
64-request in-flight bound and the counters. See
[adr/0004-agent-safety.md](adr/0004-agent-safety.md) for the safety contract.

Code: `internal/agent/verdict/fanotify_core.go` (pure, tested on any OS),
`fanotify_linux.go` (syscalls), `fanotify_other.go` (stub returning `ErrNoShim`).

## When it runs

Only when the agent is in `enforce` mode and the platform has no shim channel to listen on
(Linux and macOS today). Monitor mode never starts it. On macOS the stub returns `ErrNoShim`
and the agent keeps monitoring.

## What fanotify can and cannot see

Marked mounts: network filesystems (`nfs`, `nfs4`, `cifs`, `smb3`, channel `network_share`)
and removable or USB-attached block devices (channel `usb`). The system disk, tmpfs and
everything else are never marked. `/proc/self/mountinfo` is rescanned every 30 s so newly
inserted media is picked up.

What it sees: a process opening an existing file on a marked mount. The event carries a file
descriptor, the opener's pid and a mask.

What it does not see:

- Open flags. It cannot tell a read open from a write open.
- The destination of a copy. Writing a file to a USB stick cannot be judged at open time:
  the destination file is empty at that moment. **Write-to-USB is not covered.** Only opens
  of existing files that live on removable or network mounts are gated.
- Anything on unmarked mounts, and files already open before the mark was placed.

The decision request uses the existing channel names, destination kinds (`removable`,
`share`) and the existing `read` operation.

## Requirements

- `CAP_SYS_ADMIN`. Run the agent as root or grant the capability, for example in systemd:
  `AmbientCapabilities=CAP_SYS_ADMIN` and `CapabilityBoundingSet=CAP_SYS_ADMIN`.
- A kernel with fanotify permission events (`CONFIG_FANOTIFY_ACCESS_PERMISSIONS`).

If init or the first mark fails with EPERM, ENOSYS, EINVAL or ENOTSUP, the agent logs
`enforcement unavailable: needs CAP_SYS_ADMIN and a kernel with fanotify permission events;
monitoring continues`, does not report a healthy shim, and carries on monitoring. It never
stops the agent. No new flag or environment variable is involved.

## Semantics

| Situation | Answer |
| --- | --- |
| Policy says block (enforcement applied) | deny |
| Hard watchdog (4.5 s, always below the 5 s `ShimDeadline`) | **allow**, counted as a timeout |
| 2 s decision budget expires, no applicable fail-closed policy | allow (`ReasonTimeout`) |
| 2 s decision budget expires, applicable fail-closed blocking policy, enforcement applied | **deny** (`ReasonFailClosed`) |
| Decider error, panic, path or process cannot be resolved | allow |
| Overload (more than 64 decisions in flight) | allow |
| Event from the agent's own pid (self-deadlock guard) | allow |
| Monitor mode or kill switch (suppressed) | allow |
| Agent exits, crashes or closes the group | the kernel allows everything pending and future |

Fail-closed is the per-policy opt-in `action.fail_closed` (`policy.Action.FailClosed`). It is
never a default, only valid on a blocking verdict (the API refuses it otherwise), and applies
only to a budget expiry. A device with no bundle never denies. The console warning the ADR
asks for when this is enabled is not built yet.

`ShimAttached` (and so the heartbeat's `ShimHealthy`) is true only while a fanotify group is
initialised and at least one mount is marked. With no removable or network mount present the
enforcer keeps scanning and reports not attached.

## Latency

Same budgets as [ARCHITECTURE.md](ARCHITECTURE.md) section 4: cheap filter 1 ms, cached
verdict 5 ms, inspection under 10 MB about 200 ms, 2 s decision budget, 5 s kernel-side
ceiling. A blocked open is visible to the user for as long as the decision takes, so keep
`GateReads` off (the default) unless you need read coverage: it adds `FAN_ACCESS_PERM` and
raises the event volume sharply.

## How to test

Unit tests need no privileges: `go test ./internal/agent/verdict/...` (parser, answer-once
responder, watchdog, panic, overload, own pid, mount classification). End-to-end testing
needs a root Linux VM with a USB or NFS mount and is planned under FEAT-007. **NOT RUN.**

## Future

An eBPF LSM (`file_open` / `file_permission`) hook would see open flags and run earlier than
fanotify, and could cover write intent. It needs a recent kernel with BPF LSM enabled and is
not built.
