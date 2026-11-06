> **SCAFFOLDING -- NOT FUNCTIONAL, NOT SIGNED, NEVER BUILT OR LOADED. Contains no kernel or system-extension code.**
> UNVERIFIED.

# macOS shim build instructions (planned)

There is nothing to build today: no extension source exists in this repository.

## Prerequisites

- Xcode and command-line tools on a Mac.
- Apple Developer ID (Developer Program membership).
- The Endpoint Security entitlement (see `SIGNING_CHECKLIST.md`).

## Build

1. Create a system extension target in an app bundle (container app plus `.systemextension`).
2. Enable the hardened runtime.
3. Add the Endpoint Security entitlement and the provisioning profile.
4. Include `deploy/shims/include/dssone_verdict.h`.
5. Package the system extension inside the container app's `Contents/Library/SystemExtensions`.
6. Notarize the signed bundle with `notarytool` and staple the ticket.

Development testing on a Mac with SIP relaxed is a lab-only activity.
