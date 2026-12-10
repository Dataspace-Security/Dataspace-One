# Enforcement shims

Status (2026-12-09): the macOS shim's Swift core is compiled and its tests
pass (byte-identical with the Go agent). The Windows minifilter and the
macOS extension compile in CI (`.github/workflows/shims.yml`, green on 2026-12-09),
and the MSI and macOS package take the signed files when a build has them.
They are **still never signed and never loaded**; that needs Microsoft and
Apple (below). Their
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

## What you need to obtain (2026-12-09)

These are accounts and approvals only the company can hold. Everything else
is in this repository and builds.

**Windows**
1. Request a minifilter altitude from Microsoft (the "Minifilter altitude
   request" form). Put it in `dssonefilter.inf` (`Instance1.Altitude`,
   currently a placeholder).
2. Buy an EV code-signing certificate, and register it in a Microsoft
   Partner Center hardware dashboard account.
3. Take the `dssonefilter-unsigned` artifact from the CI run, submit it for
   attestation signing in Partner Center, and put the signed `.sys` and
   `.cat`, with the `.inf`, in `dist/driver/`. The next MSI carries them.

**macOS**
1. Join the Apple Developer Program, and create a Developer ID Application
   certificate.
2. Request the Endpoint Security entitlement
   (`com.apple.developer.endpoint-security.client`) from Apple. Expect weeks.
3. Create Developer ID provisioning profiles for the host app and the
   extension. Put their names in `project.yml` (`REPLACE_WITH_*`), then build,
   sign and notarize the app.
4. Put `DSS ONE Shim.app` in `dist/macos/` and build the package. Deploy the
   MDM profiles (system extension approval, full disk access) with your Team
   ID.

Then follow `deploy/shims/*/BUILD.md` on a lab machine before rollout.
