# Data channels — where data can leave

Every place a piece of data can move off a managed endpoint. Each shipped channel runs the
same decision pipeline (cheap filters → detection → policy → verdict); what differs per
channel is only how an operation is observed and, where the channel is synchronous, how a
verdict is delivered back.

## Status

| Status | Items |
| --- | --- |
| Shipped | 19 |
| Partial | 6 |
| Not started | 0 |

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

### Email: webmail and Outlook
`web/extension/mail.js`, `internal/agent/browser/mail.go`, `internal/server/mailcheck`,
`web/outlook-addin`. Channel `email`; the destination is the recipients' **domains**,
never their addresses, classified against the tenant's corporate domains
(`policy.ClassifyRecipients`): `destination.kinds: [external]` is the "any recipient
outside the organisation" rule, `destination.domains` matches any recipient, and
`destination.account` is personal when any recipient is outside. With no corporate
domains configured, the sending mailbox's own domain stands in for the organisation's.

- **Gmail and Outlook on the web** (`mail.google.com`, `outlook.office.com`,
  `outlook.office365.com`, `outlook.cloud.microsoft`, `outlook.live.com`): a file
  attached in the compose window is checked as `mail_attach`, and pressing Send (or
  Ctrl/Cmd+Enter) is held while the subject and body are checked as `mail_send`, with
  the same block, warn and business-reason prompts an upload gets. The agent believes
  the email channel only from a page the browser says is on one of those hosts; a mail
  kind from anywhere else is the upload or paste it would otherwise be. Pastes into the
  compose body stay `browser_upload` (the whole body is checked at Send anyway).
- **Desktop Outlook** (Windows and Mac, the new Outlook, and Outlook on the web where
  the add-in is deployed): the DSS ONE Outlook add-in, through Smart Alerts
  (`OnMessageSend`). It posts the subject, body, recipient domains and attachments (up
  to 5 MB each, ten of them) to `POST /api/v1/mail/check`, which runs the endpoint's own
  decision pipeline (`internal/agent/decision`) over the tenant's latest bundle and
  records the event through ingest, as channel `email`, user the mailbox. Only messages
  a policy matched, or that carry confidential or restricted data, are recorded.
  Deployment: [docs/deploy/outlook-addin.md](../deploy/outlook-addin.md).

Not covered: other mail clients (Thunderbird, Apple Mail, mobile mail apps); webmail
other than the five hosts above; text in an image attachment on the add-in path (the
server has no OCR); the DOM of Gmail and Outlook on the web changes without notice and
the recipient and Send selectors in `mail.js` follow it by hand. **Neither the webmail
interception nor the add-in has been run against the live Gmail, Outlook on the web, or
any real Outlook client yet** -- both are tested against reductions of their markup and
a stand-in for Office.js.

### Cloud-sync folders
`internal/agent/collectors/cloudsync*.go`. Channel `cloud_sync`: a file written into a
OneDrive, Google Drive for desktop, Dropbox or iCloud Drive folder is reported with
destination kind `external`, the provider's host as the destination (`onedrive.live.com`,
the tenant's `-my.sharepoint.com` host for OneDrive for Business, `drive.google.com`,
`dropbox.com`, `icloud.com`), and, where the client's configuration says, the account
kind for `destination.account`. Roots come from each client's own configuration:

| Client | Windows | macOS | Linux |
| --- | --- | --- | --- |
| OneDrive | `HKU\<SID>\Software\Microsoft\OneDrive\Accounts\*\UserFolder`; `Personal` is personal, `BusinessN` corporate (its `UserEmail` domain is compared with the corporate domains) | `~/Library/CloudStorage/OneDrive-Personal` / `OneDrive-<organisation>` | -- |
| Google Drive for desktop | `HKU\<SID>\Software\Google\DriveFS` `PerAccountPreferences` mount point (G: by default) | `~/Library/CloudStorage/GoogleDrive-<address>` (the address's domain decides the account) | -- |
| Dropbox | `<profile>\AppData\{Local,Roaming}\Dropbox\info.json` (personal and business folders) | `~/.dropbox/info.json`, `~/Library/CloudStorage/Dropbox*` | `~/.dropbox/info.json` |
| iCloud Drive | `<profile>\iCloudDrive` | `~/Library/Mobile Documents/com~apple~CloudDocs` | -- |

The parsers are pure and fixture-tested on every OS; the Windows registry and profile
reading is compiled and vetted, **not yet run on a machine with these clients**. Roots
are re-read every five minutes (a person signing in to OneDrive is picked up without a
restart). A write inside a sync folder is reported once, as `cloud_sync`, not again by
the file watcher on the same folder. Recorded, not blocked: like the file channel, the
write has happened when it is seen; the sync client uploads it after. Not covered: files
the client downloads into the folder read as writes too and are inspected like one;
Box, pCloud, MEGA, Nextcloud and other clients; Google Drive on Windows reports no
account, so `destination.account` is unknown there; the macOS and Linux watcher polls.

### git push
`internal/agent/githook`, `cmd/dssone-browser-host` (`git-pre-push`). Channel
`code_push`, destination the remote's host (`internal` for a remote on a local path).
`dssone-agent install` writes a hook under every git hook name into a DSS ONE hooks
directory and sets `git config --system core.hooksPath` to it; the agent keeps it there
on each start (so a git installed later is covered) unless installed with
`-no-git-hook`, and `uninstall` puts back the previous system `core.hooksPath`, or none.
The pre-push hook sends the added lines of every commit the push would publish (512 KB
at most) to the agent over the browser channel's socket (`code_push` request kind) and
blocks, warns, or asks for a reason -- at the terminal, or from `DSSONE_PUSH_REASON`
for a GUI client. Every hook then runs the repository's own `.git/hooks/<name>` (or the
system hooks directory that was there before), so existing hooks keep working.
Anything that is not the agent refusing -- no agent, no host binary, a crash -- lets the
push go.

Not covered: `git push --no-verify`; a repository, user or tool (Husky) that sets its
own `core.hooksPath`, which wins over the system setting; per-user installs (system git
configuration is an administrator's); pushes from a git that is not the system one
(some IDEs bundle their own).

### AI coding tools, CLI uploaders and MCP servers -- what is and is not covered
Code typed or pasted into an AI assistant **in the browser** is the `ai_prompt` channel
([03-ai-native-dlp.md](03-ai-native-dlp.md)), and a push is `code_push` above. Code an
AI coding assistant, a CLI uploader or an MCP tool sends **from the desktop** (Copilot
in an IDE, Claude Code, Cursor, `aws s3 cp`, `gh gist create`) goes over TLS from a
process the endpoint does not interpose on, and seeing it needs network interception,
which this product deliberately does not do (ADR-0005). It is not covered. A file such a
tool writes into a watched or cloud-sync folder is still seen there. Reporting which AI
coding assistants and MCP servers are configured on a machine (from their local config
files) was considered and left out: those files hold API keys and tokens, and reading
them to report coverage is more than this product should touch.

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
its serial (administrators). Windows records a print job; the page is stamped
only when a loaded print-path plugin ACKs (`print_stamped`). macOS and Linux
do not see print jobs.

### Secret names
`internal/server/secrets`, migration `0384_secret_names.sql`, Settings → Secret names.
The workspace names a host. The only read is `GET /v1/secret-names?limit=100`,
which returns `{"names":[...],"next":"<cursor>"}`. While `next` is set the read asks again with `&cursor=<next>` on the same path, up to 10,000 names; a failed page fails the whole read. A value is not a
field of that response, so it is not stored. A failed read keeps the previous
names. The token is sealed and is not returned. Nothing is rotated.

### Cloud location names
`internal/server/saasloc`, migration `0390_saas_locations.sql`, Settings → Cloud locations.
The workspace names a host. The only read is `GET /v1/saas-locations?limit=100`,
which returns `{"names":[...],"next":"<cursor>"}`. While `next` is set the read asks again with `&cursor=<next>` on the same path, up to 10,000 names; a failed page fails the whole read. A file is not a
field of that response, so it is not stored. A failed read keeps the previous
names. This is not Drive, SharePoint, Salesforce, or Slack, and it does not
read the files in a location.

### Secret-shaped findings
`GET /api/v1/secret-findings`. Counts events whose detector list names
`aws_access_key`, `private_key`, `jwt`, `github_token`, `google_api_key`,
`slack_token`, `stripe_live_key`, `azure_storage_key`, or
`db_connection_string`. The matched text is not selected. The response
says liveness is unknown. Nothing is rotated. An event that matched a
card number or an identity number is not in this count. Settings → Secret
names shows the counts.

### Printers already seen
`GET /api/v1/printers-seen`, Policies → Channels. Lists printers already
named on a print event, with how many jobs named each, up to 100. The
response's `stamped` is true only when at least one print event has a
confirmed page stamp (`events.print_stamped`). A printer the agent never
reported is absent.

### Print gate on all three systems
Added December 2026 (PRD 2.4). Every print job is held until it is decided: the Windows
spooler (pause, then resume or cancel) and CUPS holds on Linux and macOS. Rules for printer
allow and block lists, pages per job and per day (per device), approval before a job prints,
and print to PDF or XPS (the written file is decided as a file). Watermarking of printed
pages works for CUPS PostScript and text jobs on Linux and macOS; Windows page stamping
needs the print-path plugin, which is not built. Per-OS detail:
[SUPPORT_MATRIX.md](../SUPPORT_MATRIX.md).

### Screen capture
Added December 2026 (PRD 37). Saved screenshots are read with OCR and moved to the vault on
Block (Windows, macOS, Linux); an image put on the clipboard (Print Screen) is cleared on
Block on all three; capture tools are recorded; macOS screen-recording permission holders
are listed; a screen watermark (person, device, time) is drawn on all three (Linux needs X).
No system prevents the capture itself.

### Bluetooth and messaging apps on Windows and macOS (monitor)
Added December 2026. Files a Bluetooth sender or a messaging app (WhatsApp, Telegram,
Signal, Teams, Slack, Discord, Zoom and others) holds open are sampled every two seconds
and recorded. Linux blocks both through fanotify; Windows and macOS record only, until the
kernel components are signed.

### Remote Desktop and file-transfer clients
Added December 2026. A paste into a remote session is decided when focus moves to the RDP
client and cleared on Block (all three); copies inside a session this Windows machine hosts
are decided; drive-redirection reads are blocked on Linux and recorded on Windows and
macOS. FTP, SFTP and SCP clients (FileZilla, WinSCP, sftp, scp and others) are the new
`file_transfer` channel: Linux blocks, Windows and macOS record. VDI is not covered.

## Partial

### Network / inline proxy DLP
Explicitly out of scope as a standalone product surface in ARCHITECTURE.md — "different
product, different sales motion." Revisited narrowly as the shared foundation the
AI-egress-proxy item in [03-ai-native-dlp.md](03-ai-native-dlp.md) needs; building that
proxy for AI traffic first, rather than general network DLP, is the deliberate sequencing.

### Email gateway (MTA-level)
Explicitly out of scope. This product inspects at the endpoint mail client (the Outlook
add-in and webmail in the browser, above), not in transit — a different integration
point (Exchange/Gmail transport rules) with a different buyer.

### Database / object-storage DSPM
Stay `[~]`. PostgreSQL column sampling and Microsoft 365, Google Drive, Dropbox and Box
file scanning are now built as connectors
([15-cloud-database-connectors.md](15-cloud-database-connectors.md)). Still not covered:
S3, MySQL, SQL Server, warehouses (Snowflake, BigQuery). ADR-0007 keeps
events in Postgres and states this is a DSPM concern sharing the detection engine but
nothing else — a separate product milestone, not a gap inside endpoint DLP.

### Mobile (iOS/Android)
Explicitly out of scope. See [07-device-management-mdm-uem.md](07-device-management-mdm-uem.md)
for the related, also-deferred MDM question.

### Print watermarking
Stamping printed pages works on Linux and macOS for CUPS PostScript and plain-text jobs
(not PDF jobs); see "Print gate" above. On Windows the MarkPrint line
(`user · CLASSIFICATION`) is carried on the event; `print_stamped` is true
only when a print-path plugin ACKs over
`\\.\pipe\dataspace-dlp-printstamp` (`internal/agent/printstamp`, migration
`0397_events_print_stamped.sql`). The C print processor under
`deploy/shims/windows/printstamp/` is SOURCE ONLY — never built, signed, or
loaded — so Windows pages are still unstamped. Console Events
and `GET /api/v1/printers-seen` read the real bit. Closing this on Windows needs a signed,
loaded print processor.

### Machine-identity / secrets lifecycle, beyond detection
Stay `[~]`. The name read and the finding count do not rotate a secret and do not say
whether a key found in a file is still live. A match adds ten points on the event's score;
liveness stays unknown. Closing this needs a secrets-manager integration that can rotate,
which this product deliberately does not call today — detection and risk scoring only.

## Related pillars

- [03-ai-native-dlp.md](03-ai-native-dlp.md) — the browser channel's AI-specific extensions
- [04-policy-enforcement.md](04-policy-enforcement.md) — every channel's observations flow
  into the same policy evaluator
- [06-fleet-visibility.md](06-fleet-visibility.md) — reuses this pillar's per-OS collector
  framework for a different purpose (inventory, not decision-loop feed)
