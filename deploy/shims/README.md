> **NOT FUNCTIONAL -- SOURCE WRITTEN, NEVER COMPILED OR BUILT, NEVER SIGNED, NEVER LOADED.**
> The Windows minifilter and the macOS Endpoint Security extension exist as source in this directory. Neither has been through its platform's compiler, been signed, or run on any machine. No Windows or macOS endpoint blocks a file, USB or share operation through them. The pieces that are compiled and tested here are listed below, exactly.

# Enforcement shims (Windows, macOS)

## The split (ADR-0004, ADR-0016)

The shim is dumb: it intercepts an operation, asks the user-mode agent for a
verdict over a local channel, and applies the answer. It parses no content,
matches nothing and evaluates no policy. User mode is smart: the agent
(`internal/agent/verdict`) decodes the request, rewrites kernel facts into
policy terms, evaluates policy and answers inside its own 2 s budget. Any
failure on the shim side means ALLOW, after at most 5 s
(`DSVR_SHIM_TIMEOUT_MS`).

## Directory map

| Path | Contents | Compiled? | Tested? |
| --- | --- | --- | --- |
| `include/dssone_verdict.h` | C mirror of `internal/agent/verdict/protocol.go` | Yes, by the C test below | Constants: `header_test.go` |
| `windows/minifilter/` | `dssonefilter.sys` source, INF, vcxproj | In CI on GitHub's Windows image with the WDK (`.github/workflows/shims.yml`), unsigned; not yet run | No |
| `windows/minifilter/dsvr_frame.c` | The driver's frame codec, plain C99 | Yes, gcc on Linux | Yes: byte-identical to Go, fail-open replies (`shims_test.go`) |
| `windows/minifilter/dssone_port.h` | Port name, control message | -- | Constants: `fltport_header_test.go` |
| `windows/wfp/` | WFP callout skeleton (SMB 445 connects) | **No** | No; the agent permits everything it asks |
| `macos/Extension/`, `macos/HostApp/` | ES system extension + activating host app (Swift) | In CI with Xcode on GitHub's macOS image (`shims.yml`), unsigned; not yet run | No |
| `macos/Sources/DSSOneShimCore/` | Codec, deadline maths, volume rules, response table (pure Swift) | **Yes**: Swift 5.10 on Linux (2026-12-09, `swift:5.10` container) and macOS in CI | **Yes**: all 12 tests pass, including the golden bytes Go writes (byte-identical); constants: `swift_protocol_test.go` |
| `macos/project.yml`, `Package.swift` | XcodeGen spec, SwiftPM manifest | **No** | -- |
| `testdata/` | Golden request/response bytes written by Go | -- | Go, C and Swift tests all compare against them |

The user-mode halves are Go, built and tested on every change:

- Windows filter-port client: `internal/agent/verdict/fltport.go` (framing,
  readers, reconnect, attach reporting; tested with a fake port) and
  `listener_windows_fltport.go` (fltlib.dll calls; compiles for windows,
  never run). The named pipe (`listener_windows.go`) stays for the shim
  simulator and tests; the driver does not use it.
- macOS Unix socket: `listener_darwin.go` (unchanged; the extension connects
  to it).
- Enrichment (NT path -> drive letter / UNC, SID -> account, uid -> user):
  `enrich*.go`, rules tested on every OS.
- Agent wiring: `internal/agent/shim.go`. In enforce mode the agent loads
  and connects to the Windows driver; `shim_healthy` is true exactly while a
  driver or extension connection is live.

Linux uses user-mode fanotify and needs no shim.

## Packaging, ready for the signed files

- **Windows:** put the attestation-signed `dssonefilter.sys`, its `.inf` and
  `.cat` in `dist/driver/` before `scripts/build-msi.sh`. The MSI then
  carries them in `<install>\driver`, `dssone-agent install` adds the
  driver to the driver store (`pnputil /add-driver … /install`), the agent
  loads it in enforce mode, and `uninstall` unloads and removes it.
- **macOS:** put the signed, notarized `DSS ONE Shim.app` in `dist/macos/`
  before `scripts/build-macos-pkg.sh`. The package installs it in
  /Applications and its install step asks macOS to activate the extension
  as the person at the screen (an MDM profile approves it silently).
- **Without the files,** the installers are exactly as before and the
  endpoint monitors.

## What blocks each platform

Windows (`windows/BUILD.md`, `windows/SIGNING_CHECKLIST.md`):
Visual Studio 2022 + WDK build machine and a Windows lab VM; a
Microsoft-allocated minifilter altitude; an EV code-signing certificate and a
Partner Center account for attestation signing.

macOS (`macos/BUILD.md`, `macos/SIGNING_CHECKLIST.md`):
a Mac with Xcode and XcodeGen; Apple Developer Program membership and a
Developer ID; the Endpoint Security entitlement
`com.apple.developer.endpoint-security.client` (granted by Apple on request,
long lead time); Developer ID provisioning profiles; notarization; the MDM
profiles with the real Team ID.

Until those exist, Windows and macOS endpoints in enforce mode report
`shim_healthy=false` and the console shows them as unable to block file,
USB and share operations. Browser uploads are still blocked through the
extension.
