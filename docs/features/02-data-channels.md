# Data channels — where data can leave

Every place a piece of data can move off a managed endpoint. Each shipped channel runs the
same decision pipeline (cheap filters → detection → policy → verdict); what differs per
channel is only how an operation is observed and, where the channel is synchronous, how a
verdict is delivered back.

## Status

| Status | Items |
| --- | --- |
| Shipped | 7 |
| Not started | 7 |

## Shipped

### File activity
`internal/agent/collectors` (file watcher). Create/modify/rename/delete on watched
directories, via `ReadDirectoryChangesW`/USN journal on Windows.

### USB / removable media
`internal/agent/collectors`, `internal/agent/collectors/usbid*.go`. Hardware-serial
identity rather than the volume serial, which is set at format time and defeats an
allow-list on a right-click. The USB identity parser (`usbid.go`) is pure and tested
exhaustively; the device-stack walk that obtains the string it parses
(`usbid_windows.go`) is compiled and vetted, not yet executed on real hardware — see
[docs/AGENT.md](../AGENT.md#verification-status).

### Clipboard, print
`internal/agent/collectors/portable.go`, `*_windows.go`. Clipboard copy-out and print
job observation. Same verification-status caveat as above for the Windows-native halves.

### Browser upload, browser paste, AI-assistant prompt, AI-assistant response
`internal/agent/browser`, `web/extension`. Covered in full detail in
[03-ai-native-dlp.md](03-ai-native-dlp.md) for the AI-prompt and AI-response cases
specifically; the upload and paste paths are the general web-channel interception
ADR-0005 chose an extension for over TLS interception.

### Disk-at-rest discovery scan
`internal/agent/discovery`. Checkpointed, resumable, idle-aware. An unfinished scan
resumes where it left off rather than restarting, and it pauses while the machine is
visibly in use rather than competing for I/O with the user.

### Granular device-control modes
`internal/policy` (`Condition.Operation`, `Input.Operation`), `internal/agent/decision`,
`internal/server/store` (replay), `internal/server/api` (publish-time validation),
`web/console/src/pages/PolicyEditor.tsx`. A policy can now name
`collector.Observation.Operation` directly — a read-only USB rule is two ordinary
policies (allow `operation: [read]`; block the write operations -- `file_copy`, `create`,
`modify` -- on the same channel) rather than a new verdict shape. Under strictest-wins
(section 3 of [POLICY_MODEL.md](../POLICY_MODEL.md)) the block must name the writes: a block
on the whole channel would also match reads and win. Verified at
every software layer a live server touches: the evaluator, the decision loop with a real
`Observation`, event replay/simulation against real Postgres, API publish-time validation,
and — live, against a running console and server, not only Vitest — the guided editor's
"Applies to" control, including saving a policy and reopening it to confirm the selection
round-trips. What is not yet verified is whether the kernel enforcement shim itself
applies a different verdict to a write than a read on real Windows hardware: the shim
that would do that is "compiled and vetted, not yet executed" for the whole USB channel,
same open item named above and in
[04-policy-enforcement.md](04-policy-enforcement.md)'s kernel-enforcement-shim entry, and
operation-awareness does not change that status.

### Device-control rules (Protect > Device control)
`internal/policy/devicecontrol.go`, `internal/server/api/devicecontrol.go`,
`internal/agent/collectors/blockdev.go`, `encryption.go`, `web/console/src/lib/deviceControl.ts`.
A rule matches any removable storage, a class (USB storage, printers), a vendor/product
id, or one serial, scoped to all devices or one device group, and allows, makes
read-only, blocks, or allows writes only to an encrypted drive. Each rule is an ordinary
policy whose document keeps the rule (`device_control`); the server compiles the match
and action from it on every save, so rules get versions, stages (new rules start in
Simulate), publish, rollout, simulation and policies-as-code without a table of their
own.

Precedence: device-control rules are ordered (`POST /api/v1/device-control/order`), and
the first rule that matches a device decides. The bundle compiler adds "and not any
earlier enforcing rule's device" to each rule, so the endpoint runs the ordinary
strictest-wins evaluator. A rule still in Simulate or Notify exempts nothing, and rules
about sensitive data still apply to an allowed device.

New model fields: `destination.encrypted` (a qualifier; unknown matches neither value, and
allow-encrypted-only compiles to `not {encrypted: true}` so unknown is refused) and
`device.groups` (expanded to the group's member ids at compile time).

Encryption detection: Linux reads dm-crypt/LUKS from sysfs (following dm slaves, which
also means an opened LUKS stick is now gated at all); Windows asks
`Win32_EncryptableVolume` for BitLocker To Go; macOS parses `diskutil info -plist`. The
parsers are tested on fixtures; the Windows and macOS calls have not run on their
systems. Hardware-encrypted sticks read as unencrypted; allow them by vendor and product.

Enforced today on Linux only (fanotify, which now also reads the stick's VID/PID/serial
from sysfs). Windows records until the signed file-system driver ships; macOS has no
agent. "Allow this device" on a USB event or incident opens a prefilled Allow rule for
its serial (administrators). Print watermarking is designed but not available: it needs
the Windows print shim, which does not exist.

## Not started

### Network / inline proxy DLP
Explicitly out of scope as a standalone product surface in ARCHITECTURE.md — "different
product, different sales motion." Revisited narrowly as the shared foundation the
AI-egress-proxy item in [03-ai-native-dlp.md](03-ai-native-dlp.md) needs; building that
proxy for AI traffic first, rather than general network DLP, is the deliberate sequencing.

### Email gateway (MTA-level)
Explicitly out of scope. This product inspects at the endpoint mail client, not in
transit — a different integration point (Exchange/Gmail transport rules) with a different
buyer.

### Cloud/SaaS API scanning
Drive, SharePoint, Salesforce, Slack, Confluence. No code. Needs: one connector per vendor
against that vendor's own security/DLP API (Google Workspace Alert Center, Microsoft Graph
security API, Salesforce Event Monitoring), reusing the shared detection engine on
whatever content each API returns — the same engine, a new content source, not a new
detection subsystem.

### Database / object-storage DSPM
S3, RDS, warehouses (Snowflake, BigQuery). Explicitly out of scope; ADR-0007 keeps
events in Postgres and states this is a DSPM concern sharing the detection engine but
nothing else, a separate milestone.

### Mobile (iOS/Android)
Explicitly out of scope. See [07-device-management-mdm-uem.md](07-device-management-mdm-uem.md)
for the related, also-deferred MDM question.

### Print watermarking
Print jobs are observed (what was printed, by whom, when) but not marked. Needs
integration at the print spooler or driver level to stamp a traceable watermark on the
physical output itself. Watermarking with the user and time is designed for Device control,
and the console lists it as not available: it needs the Windows print shim, which does not
exist yet, and no page is stamped today.

### Machine-identity / secrets lifecycle, beyond detection
The detection engine finds an AWS key or a private key *in content*
([01-detection-classification.md](01-detection-classification.md)); it does not rotate
one, vault one, or know that a key it just flagged is still live in production. Needs
integration with a secrets manager (HashiCorp Vault, AWS Secrets Manager) so a detected
secret ties to a rotation workflow, not only an incident record.

## Related pillars

- [03-ai-native-dlp.md](03-ai-native-dlp.md) — the browser channel's AI-specific extensions
- [04-policy-enforcement.md](04-policy-enforcement.md) — every channel's observations flow
  into the same policy evaluator
- [06-fleet-visibility.md](06-fleet-visibility.md) — reuses this pillar's per-OS collector
  framework for a different purpose (inventory, not decision-loop feed)
