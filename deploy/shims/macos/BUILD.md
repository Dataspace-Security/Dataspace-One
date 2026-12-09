> **NOT FUNCTIONAL -- SOURCE WRITTEN, BUILT UNSIGNED IN CI (shims.yml), NEVER SIGNED, NEVER LOADED.**
> None of these steps has been run. They are the intended procedure.

# Building, signing and activating the macOS extension

Each step lists the Phase 0 item it is blocked on.

## 0. What can be checked today, on Linux

    /snap/bin/go test ./deploy/shims/ ./internal/agent/verdict/

checks the Swift `DSVR` constants and string order against `protocol.go`, and
that the project, host app and MDM profile name the same extension bundle.
No Swift is compiled.

## 1. Core tests -- needs any machine with a Swift 5.9+ toolchain

    cd deploy/shims/macos && swift test

Runs the codec against `../testdata` (the bytes Go writes), the deadline
maths, the volume rules and the response table. Needs no entitlement.

## 2. Compile -- needs a Mac with Xcode 15+ and XcodeGen

    cd deploy/shims/macos
    xcodegen generate
    xcodebuild -project DSSOneShim.xcodeproj -scheme DSSOneShimHost -configuration Release \
        CODE_SIGNING_ALLOWED=NO build

Compiling without signing works with no Phase 0 item. Expect to fix Swift
import details (ES union member names, nullability of `es_file_t` pointers)
the first time.

## 3. Sign -- needs the Developer ID and the ES entitlement (Phase 0)

Replace `REPLACE_WITH_TEAM_ID`, `REPLACE_WITH_HOST_PROFILE` and
`REPLACE_WITH_EXTENSION_PROFILE` in `project.yml` with the real Team ID and
two Developer ID provisioning profiles: the host app's carrying System
Extension, the extension's carrying Endpoint Security. Build signed:

    xcodebuild -project DSSOneShim.xcodeproj -scheme DSSOneShimHost -configuration Release build
    codesign --verify --deep --strict --verbose=2 "build/Release/DSS ONE Shim.app"
    codesign -d --entitlements - "build/Release/DSS ONE Shim.app/Contents/Library/SystemExtensions/com.dataspace.dlp.agent.endpoint-security.systemextension"

## 4. Notarize -- needs the Developer ID (Phase 0)

    ditto -c -k --keepParent "DSS ONE Shim.app" shim.zip
    xcrun notarytool submit shim.zip --keychain-profile dssone-notary --wait
    xcrun stapler staple "DSS ONE Shim.app"

## 5. Package and activate -- needs steps 3-4, and the MDM profiles with the real Team ID

The agent pkg (`scripts/build-macos-pkg.sh`) installs `DSS ONE Shim.app` to
`/Applications` (system extensions can only be activated from there). Its
postinstall then runs, after the agent is registered:

    "/Applications/DSS ONE Shim.app/Contents/MacOS/DSS ONE Shim" --activate

and the preinstall / uninstall runs `--deactivate`. Exit codes: 0 done,
1 failed, 2 timed out, 3 needs a reboot, 4 needs user approval (the MDM
profile is missing). Not wired into the pkg yet.

MDM must deliver, before the pkg:

- `deploy/macos/profiles/dssone-agent-system-extension.mobileconfig` with
  `REPLACE_WITH_TEAM_ID` replaced (approves the extension, no user prompt);
- a PPPC entry granting Full Disk Access to the extension's bundle ID
  (`es_new_client` returns `ERR_NOT_PERMITTED` without it). The existing
  `dssone-agent-pppc.mobileconfig` covers only the agent binary today.

## 6. Lab checks -- needs a Mac (Phase 0: test hardware)

- `systemextensionsctl list` shows the extension activated and enabled.
- Copy to a USB stick under a blocking device-control policy -> denied.
- Stop the agent (`launchctl bootout`) -> the same copy succeeds at once.
- Suspend the agent (`kill -STOP`) -> the copy succeeds after at most 5 s,
  and ES never kills the client (`log show --predicate 'subsystem == "com.apple.endpointsecurity"'`).
- The console shows the Mac in enforce mode with `shim_healthy` true while
  the extension runs, false after `--deactivate`.
