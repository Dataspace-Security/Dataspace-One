# ADR-0016: Enforcement shim scope

Status: accepted. UNVERIFIED: no Go toolchain was available when this was written.

## Context

ADR-0004 splits enforcement into a dumb shim and a smart user-mode service,
and requires fail-open behaviour. A kernel driver (Windows) or Endpoint
Security system extension (macOS) must be signed by the platform vendor before
it can load on production machines. We have no WDK, Xcode, EV certificate,
Apple Developer ID or Endpoint Security entitlement, and no way to build or
test any of it.

## Decision

1. Linux enforces in user mode (fanotify permission events, `StartLocalEnforcer`). It needs no kernel code and no signing, so it ships first. Still UNVERIFIED on real hardware.
2. Windows and macOS ship as scaffolding under `deploy/shims`: design, build notes, signing checklists and a shared C header. The user-mode halves exist in Go (named pipe, Unix socket with a root-only peer check).
3. No unsigned kernel or system-extension code ships. A driver that cannot be signed cannot load on Secure Boot machines and risks destabilizing hosts when it can.
4. The C header is kept in lock-step with `protocol.go` by `internal/agent/verdict/header_test.go`.

## Consequences

- Windows and macOS endpoints are monitor-only until the procurement items in `deploy/shims/README.md` are done and a real shim is written, signed and lab-tested.
- Documentation must say so plainly (`docs/ENFORCEMENT_SHIMS.md`).
- When a shim is added it follows the rules in `dssone_verdict.h`: 5000 ms timeout then allow, allow on every error.
