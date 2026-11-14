# Enforcement shims

Status: UNVERIFIED. Nothing here was compiled, signed or run on this host
(no Go toolchain, WDK or Xcode).

**This is not production kernel code.** Windows and macOS kernel-side shims do
not exist; only design scaffolding is in `deploy/shims`. See
`docs/adr/0016-enforcement-shim-scope.md`.

## Platform matrix

| Platform | User-mode half | Kernel / extension half | Status |
| --- | --- | --- | --- |
| Linux | fanotify permission events in user mode (`StartLocalEnforcer`) | none needed | Implemented, UNVERIFIED |
| Windows | Named pipe `\\.\pipe\dataspace-dlp-verdict` (`listener_windows.go`, SYSTEM+Administrators DACL, squat protection) | Minifilter + WFP: scaffolding only | Kernel half blocked on WDK, EV cert, attestation signing |
| macOS | Unix socket `/var/run/dssone/verdict.sock` (`listener_darwin.go`, root-only peers, root-owned non-symlink dir) | Endpoint Security system extension: scaffolding only | Extension blocked on Xcode, Developer ID, ES entitlement, notarization |

## Shared protocol

Defined in `internal/agent/verdict/protocol.go`, mirrored in
`deploy/shims/include/dssone_verdict.h`: magic `DSVR` (0x44535652), version 1,
max frame 131072 bytes, little-endian, decisions allow=0/deny=1, reasons 0..5
(5 = fail-closed). `header_test.go` fails when the two drift.

Shim rules: 5000 ms hard timeout then allow; allow on parse error, absent
service or version mismatch; never block the kernel on user mode without a
timeout.

## Blocked on procurement

- Windows: WDK + Visual Studio, EV code-signing certificate, Partner Center attestation signing.
- macOS: Xcode, Apple Developer ID, `com.apple.developer.endpoint-security.client` entitlement from Apple, notarization, MDM approval profile.

## How ShimAttached is reported

The agent heartbeat reports `ShimHealthy` from `ShimAttached()`, which feeds
the rollout gate and the compliance `enforcement_capable` probe. For the
Windows pipe and macOS socket, attached means at least one live shim
connection to the listener; before a real shim exists the count is zero, so
those endpoints report no shim. Linux reports attached through the local
enforcer registration (`RegisterShim`) rather than a connection count.
