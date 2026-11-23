# Enforcement shims

Status: the Windows minifilter and the macOS Endpoint Security extension are
**source written, never compiled, never signed, never loaded**. Their
user-mode halves are Go, built and tested on every change. Linux enforcement
(fanotify, in user mode) needs no shim.

**No Windows or macOS endpoint blocks file, USB or share operations today.**
See `deploy/shims/README.md` for exactly which pieces are compiled and tested
and `docs/adr/0016-enforcement-shim-scope.md` for the decision.

## Platform matrix

| Platform | User-mode half (Go, tested) | Kernel / extension half | Status |
| --- | --- | --- | --- |
| Linux | fanotify permission events in user mode (`StartLocalEnforcer`) | none needed | Implemented, UNVERIFIED on hardware |
| Windows | Filter communication port client `\DssOneVerdictPort` (`fltport.go`, `listener_windows_fltport.go`); the agent loads the driver (`FilterLoad`) in enforce mode only. Named pipe `\\.\pipe\dataspace-dlp-verdict` kept for the simulator. | Minifilter `dssonefilter.sys` (`deploy/shims/windows/minifilter`), optional WFP callout skeleton (`deploy/shims/windows/wfp`) | Source only. Blocked on WDK build machine, lab VM, altitude, EV cert, attestation signing |
| macOS | Unix socket `/var/run/dssone/verdict.sock` (`listener_darwin.go`, root-only peers, root-owned non-symlink dir) | ES system extension + host app (`deploy/shims/macos`) | Source only. Blocked on Xcode, Developer ID, ES entitlement, notarization, MDM profiles |

## Shared protocol

Defined in `internal/agent/verdict/protocol.go`, mirrored in
`deploy/shims/include/dssone_verdict.h` (C) and
`deploy/shims/macos/Sources/DSSOneShimCore/Protocol.swift` (Swift): magic
`DSVR` (0x44535652), version 1, max frame 131072 bytes, little-endian,
decisions allow=0/deny=1, reasons 0..5 (5 = fail-closed). Drift is caught by
`header_test.go`, `fltport_header_test.go` and `swift_protocol_test.go`, and
`deploy/shims/testdata` holds golden bytes Go writes and the C (compiled here)
and Swift (not compiled here) codecs are tested against.

Shim rules: 5000 ms hard timeout then allow; allow on parse error, absent
service or version mismatch; never block the kernel on user mode without a
timeout; the shim parses no content and holds no policy.

## Enrichment

Shims report what the kernel has cheaply: NT paths and a SID (Windows), a uid
(macOS). `verdict.PlatformEnrich` rewrites them inside the decision budget:
`\Device\HarddiskVolume9\x` -> `E:\x`, `\Device\Mup\srv\share\x` ->
`\\srv\share\x` (and `dest_volume` -> `\\srv\share`), SID -> `DOMAIN\user`,
uid -> user name.

## How shim_healthy is reported

The heartbeat reports `ShimHealthy` from `Server.ShimAttached()`, which feeds
the device page's "can block", the coverage gaps, the rollout gate and the
compliance `enforcement_capable` probe.

- Windows: true while the agent holds a live filter-port connection to the
  driver (`RunFilterPort` registers it for exactly the life of the
  connection), or a pipe connection. In monitor mode the agent does not load
  the driver, so it is false.
- macOS: true while the extension holds its socket connection.
- Linux: true while the fanotify enforcer has marked at least one mount
  (`RegisterShim`).

Before a signed driver or extension exists, Windows and macOS devices in
enforce mode report false and the console says they cannot block.
