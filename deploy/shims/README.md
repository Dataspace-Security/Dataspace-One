> **SCAFFOLDING -- NOT FUNCTIONAL, NOT SIGNED, NEVER BUILT OR LOADED. Contains no kernel or system-extension code.**
> UNVERIFIED: nothing under this directory has been compiled, signed, loaded or run.

# Enforcement shims (Windows, macOS)

This directory holds the design, build notes and signing checklists for the
two OS enforcement shims, plus the C header that mirrors the verdict wire
protocol. It does not hold a driver or an extension.

## The split (ADR-0004, ADR-0016)

The shim is dumb: it intercepts an operation, asks the user-mode agent for a
verdict over a local channel, and applies the answer. It parses nothing,
matches nothing and evaluates no policy. User mode is smart: the agent
(`internal/agent/verdict`) decodes the request, evaluates policy and answers
inside its own budget. Any failure on the shim side means ALLOW.

## Directory map

| Path | Contents |
| --- | --- |
| `include/dssone_verdict.h` | C mirror of `internal/agent/verdict/protocol.go`. Kept in lock-step by `header_test.go`. |
| `windows/` | Minifilter + WFP design, build notes, signing checklist. |
| `macos/` | Endpoint Security system extension design, build notes, signing checklist. |

User-mode halves that DO exist in Go: the Windows named pipe
(`listener_windows.go`) and the macOS Unix socket (`listener_darwin.go`).
Linux uses user-mode fanotify and needs no shim.

## What is missing

Windows:
- Windows Driver Kit (WDK) and a Visual Studio build.
- An EV code-signing certificate and Microsoft Partner Center attestation signing.

macOS:
- Xcode, an Apple Developer ID.
- The Endpoint Security entitlement `com.apple.developer.endpoint-security.client`, which Apple grants on request with a long lead time.
- Notarization.

Until those exist, no enforcement happens on Windows or macOS through a kernel
or system-extension path.
