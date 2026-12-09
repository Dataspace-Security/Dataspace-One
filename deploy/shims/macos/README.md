> **NOT FUNCTIONAL -- SOURCE WRITTEN, BUILT UNSIGNED IN CI (shims.yml), NEVER SIGNED, NEVER LOADED.**
> The Swift sources here have been read, not built: no Mac, Xcode or Swift toolchain was available. The Endpoint Security entitlement has not been granted. No macOS endpoint blocks anything through this extension.

# macOS enforcement shim: Endpoint Security system extension

| Path | What it is |
| --- | --- |
| `Extension/main.swift` | Starts the mount watcher, the agent connection, then the ES client |
| `Extension/EndpointSecurityShim.swift` | `es_new_client`, muting, subscriptions, the handler, `es_respond_*` |
| `Extension/VerdictClient.swift` | One persistent connection to the agent's Unix socket; out-of-order responses matched by id |
| `Extension/VolumeWatcher.swift` | `getfsstat(MNT_NOWAIT)` + DiskArbitration + IOKit (USB serial), off the hot path |
| `Extension/Info.plist`, `*.entitlements`, `Bridging-Header.h` | Bundle metadata, `com.apple.developer.endpoint-security.client`, libbsm |
| `HostApp/` | `DSS ONE Shim.app`: `--activate` / `--deactivate` through `OSSystemExtensionRequest`; `com.apple.developer.system-extension.install` |
| `Sources/DSSOneShimCore/` | Pure Swift: DSVR codec, ES deadline maths, volume classification, response table |
| `Tests/DSSOneShimCoreTests/` | XCTest for the core, against `../testdata` golden bytes (never run) |
| `project.yml` | XcodeGen spec: host app + system extension, bundle IDs, signing placeholders |
| `Package.swift` | SwiftPM manifest for the core and its tests |

Bundle identifiers: host app `com.dataspace.dlp.agent`, extension
`com.dataspace.dlp.agent.endpoint-security` -- the one
`deploy/macos/profiles/dssone-agent-system-extension.mobileconfig` approves
(`deploy/shims/shims_test.go` checks the project, the host app and the
profile agree).

## What it asks about

Only events whose target is under `/Volumes/` or `/Network/` are delivered
at all (inverted target-path muting, macOS 13+), and of those only targets on
a mount classified removable (USB / SD / FireWire / not internal, not a disk
image) or network (`smbfs`, `afpfs`, `nfs`, `webdav`), read-write.

| ES event | Condition | Wire `operation` | `path` (what the agent inspects) |
| --- | --- | --- | --- |
| `AUTH_OPEN` | `fflag & FWRITE` | `write` | the file |
| `AUTH_CREATE` | -- | `write` | the new file |
| `AUTH_RENAME` | destination in scope | `rename` | the source (it has content) |
| `AUTH_CLONE` | target dir in scope | `file_copy` | the source |
| `AUTH_COPYFILE` | target in scope | `file_copy` | the source |

`sid` is the effective uid; the agent resolves the user name. `dest_volume` is
the mount point; `dest_serial` the USB serial number when there is one.

## Fail-open rules, and where each lives

- Agent not connected -> immediate ALLOW (`VerdictClient.ask`).
- Time left before the ES deadline minus a 1 s margin under 50 ms ->
  immediate ALLOW; otherwise wait min(5 s, that) (`AskBudget`).
- 64 questions already in flight -> immediate ALLOW.
- Frame over 128 KiB, write not done in 250 ms, connection lost, malformed
  reply, wrong id, unknown decision byte -> ALLOW (`shouldDeny`,
  `PendingTable`).
- A volume mounted since the last 5 s snapshot -> ALLOW and refresh.
- Responses are never cached (`cache: false`): an ALLOW cached for an open
  would let later writes through unasked.
- This process and `/usr/local/bin/dssone-agent` are muted, so the agent's
  content inspection never waits on itself.

## Attach reporting

The extension keeps one connection to `/var/run/dssone/verdict.sock` open
while it runs. The agent counts live connections (`Server.ShimAttached`), so
the heartbeat's `shim_healthy` is true while the extension is running and
connected, and false when it is not installed, not approved, crashed, or
denied by ES. The extension checks the socket's peer is root before asking
anything (the agent checks the same of the extension).

## Known limits

- Mount points outside `/Volumes/` and `/Network/` (a share mounted into a
  home directory with `mount_smbfs`) are not watched.
- Thunderbolt and other external disks DiskArbitration reports as internal
  are not classified removable.
- `AUTH_OPEN` and `AUTH_CREATE` for the same new file can both ask; the
  second is a second, quick round trip.
- A write to a stick is decided when the file is opened or created, before
  any data exists: a device-control decision. Content is inspected on
  rename, clone and copyfile, where the source has its bytes.

Build, sign and activate: `BUILD.md`, `SIGNING_CHECKLIST.md`.
