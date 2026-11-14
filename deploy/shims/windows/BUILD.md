> **SCAFFOLDING -- NOT FUNCTIONAL, NOT SIGNED, NEVER BUILT OR LOADED. Contains no kernel or system-extension code.**
> UNVERIFIED.

# Windows shim build instructions (planned)

There is nothing to build today: no driver source exists in this repository.
When source is added, this is the intended build.

## Prerequisites

- Visual Studio with the "Desktop development with C++" workload.
- Windows Driver Kit (WDK) matching the Visual Studio and target Windows SDK versions.
- A dedicated lab VM (snapshot before every load).

## Build

1. Open the driver solution in Visual Studio, or build from a Developer Command Prompt with `msbuild <solution>.sln /p:Configuration=Release /p:Platform=x64`.
2. Include `deploy/shims/include/dssone_verdict.h` rather than copying it.
3. Produce the `.sys`, `.inf` and `.cat` package.

## Test signing (lab VM only)

- Enable test signing in the lab VM only: `bcdedit /set testsigning on`, then reboot.
- Sign the package with a test certificate.
- Never enable test signing on a production or customer machine.
- Keep a snapshot and the safe-mode kill-switch steps (ADR-0004 control 4) at hand before the first load.

Production loading requires attestation signing; see `SIGNING_CHECKLIST.md`.
