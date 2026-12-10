# Fleet visibility & endpoint security (the osquery/Fleet shape)

The collector framework (`internal/agent/collectors`, one Go interface, per-OS
implementations) is the right foundation for this pillar. Scheduled software inventory used
it for something beyond the decision loop for the first time — answering what a device
currently has on it, not just what moved through it — and file-integrity monitoring is a
second slice built the same way, back inside the existing collector and event pipeline
rather than a new one.

## Status

| Status | Items |
| --- | --- |
| Shipped | 12 |
| Partial | 1 |
| Not started | 0 |

## Shipped

### Scheduled software inventory
`internal/agent/software`, `internal/server/store/software.go`,
`internal/server/agentapi/software.go`, the console's Software page. The Fleet/osquery-class
feature Fleet's own usage data shows is used day to day, sequenced ahead of live ad-hoc
query (below) for exactly that reason.

Shipped shape, for what "scheduled inventory" turned out to need in practice rather than
the sketch that preceded it:

- **Agent side:** `internal/agent/software` is a plain interval loop, not a checkpointed
  scanner like `internal/agent/discovery` — listing installed software is a single, fast,
  in-memory operation (a registry read), not a filesystem walk that can run for hours, so
  there is no partial state to resume. `Lister` is the platform seam: a Windows
  implementation reads the registry's three Uninstall locations (64-bit, WOW6432Node for
  32-bit apps, and per-user under HKCU), de-duplicated and filtered the way Windows itself
  excludes `SystemComponent` entries from Add/Remove Programs. Compiled and vetted for
  `windows/amd64` and `windows/386`, not executed on real hardware — the same verification
  status as the rest of this agent's Windows-native code (see
  [docs/AGENT.md](../AGENT.md#verification-status)). Every other platform reports nothing,
  honestly, rather than erroring.
- **Wire protocol:** `protocol.SoftwareReport`, documented in full in
  [docs/AGENT_PROTOCOL.md](../AGENT_PROTOCOL.md), section 6. No generation and no `final`
  flag, unlike `/findings` — every report is already a complete snapshot, so the server
  upserts what is present and deletes what is not, in one transaction. An empty report is
  not a special case: it retires everything, because a device with nothing installed is
  reporting the truth.
- **Storage:** `device_software`, unique on `(tenant_id, device_id, name, version)` rather
  than `(device_id, name)` — a version upgrade is visibly a new row with its own
  `first_seen`, the same reasoning `discovery_findings` already applies to a rescan not
  losing when a file first appeared. Added to `tenantScopedTables` in
  `isolation_test.go`, which failed until it was — the structural test finding the
  omission before a customer would have, exactly as its own comment says it exists to do.
- **Console:** a Software page (search by name, one table, a device and entry count), and —
  since it needed a real light/dark toggle to ship a genuinely modern page — a
  `ThemeToggle` in the sidebar, Zustand-backed, cycling system/light/dark. The console's
  `styles.css` already had validated light and dark tokens with no control to switch them
  manually; this is the first thing that reaches for it.
- Tested end to end: the reporter's interval loop and error handling with fake listers and
  publishers, a real-Postgres suite covering replacement, version upgrades, an empty
  report retiring everything, and device identity coming from the certificate rather than
  the request body, plus the theme store's state-transition logic.

### File-integrity monitoring
`internal/agent/collectors/fim.go`, wired into the existing decision loop and event
pipeline rather than a new protocol and store table the way software inventory needed —
FIM's observations are event-shaped ("this specific file changed at this moment"), which
the agent already has a channel for.

- **A tripwire, not a content feed**, and portable rather than platform-specific: hashing a
  file needs nothing an operating system does not already give every Go program, unlike a
  live filesystem-event stream, and an interval poll (default one hour) is the right trade
  for paths chosen to change rarely by design. `internal/agent/collectors/fim.go`
  implements the plain `collector.Collector` interface every other channel already does,
  so it needed no new wire protocol, no new store table, and no new endpoint — it reuses
  `protocol.Event`, `POST /events`, and the existing `events` table end to end.
- **Reported once per actual change**, not once per interval: a persisted baseline
  (`fim-baseline.json` in the agent's data directory) is what makes "unchanged" silent and
  "changed" or "deleted" fire exactly once. A path deleted and then replaced with different
  content is still caught — the last known-good hash is kept, marked deleted, rather than
  discarded, specifically so a reappearance is compared against it rather than silently
  re-baselined as if nothing had happened.
- **A new decision-loop path, not a cheap-filter skip.** `shouldSkip`'s existing skip
  branch hard-codes `Allow` and never reaches `policy.Evaluate` at all — correct for an
  empty file or a delete op, and wrong for FIM, where a tenant's `warn` +
  `create_incident` policy has to be reachable. `Evaluate` gives this channel its own
  branch: content is never read (the signal is that the file changed, not what it now
  contains), but policy is still evaluated on the channel alone. Documented in
  [docs/POLICY_MODEL.md](../POLICY_MODEL.md), section 8, including why `block` and
  `quarantine` are recorded but not enforced on this channel — there is no interception
  point in its path, since the observation arrives after the change already happened.
- **Weighted in risk scoring on its own terms** (`internal/server/risk/score.go`): the
  existing `channelPoints` table scores "how hard is this to undo or observe," which
  presumes something moved. Nothing moves here, so `fim` is scored instead on what a
  tenant chose to tripwire being, by construction, named as security-critical.
- Tested end to end: eleven collector-level cases covering first sight, no-op on
  unchanged, report-once on change and on deletion, the deleted-then-replaced case, an
  identical restore staying silent, a path dropped from configuration keeping its
  baseline, and baseline persistence across a restart; plus a decision-loop test proving a
  `fim` policy is actually reachable and that content is never inspected.

### Live ad-hoc query
osquery's actual headline feature: ask a specific device a specific question right now.
Sequenced after scheduled inventory as planned, on new operator-command plumbing
(`GET /commands`, `POST /commands/{id}/result`) that was documented since
[docs/AGENT_PROTOCOL.md](../AGENT_PROTOCOL.md) was first written but never built — this is
the first thing to actually use it, in the shape the docs described: generic command
dispatch, not a bespoke query-only mechanism, so scan-now, collect-diagnostics, update, and
uninstall (all named in that same table since before any of them existed) can reuse the
same wire path.

Shipped shape, one device at a time:

- **Protocol:** `device_commands`, an operator-command table distinct from both
  `discovery_findings`'s append-only generations and `device_software`'s snapshot-replace —
  a short-lived request/response row, `completed_at`/`result`/`error` filled in by the
  device that answers it. Long-poll wake on both ends
  (`internal/server/commands`: `PendingNotifier` for the agent, `ResultNotifier` for the
  console), the identical per-replica-plus-cross-replica-poll shape
  `internal/server/bundle`'s `Notifier` already uses for policy distribution, applied to a
  different pair of questions. Documented in full in
  [docs/AGENT_PROTOCOL.md](../AGENT_PROTOCOL.md), section 7.
- **Query surface:** a fixed table list, never arbitrary SQL or a free-text question — the
  same discipline osquery itself uses, and the reason is sharper here than there: a device
  answering an operator's query is exactly the shape of capability a compromised or spoofed
  control plane would want to abuse. `device_info` is the one table implemented today
  (hostname, OS, agent version, mode, bundle version, uptime); an unrecognised table comes
  back as an error result, not a dropped command.
- **Console:** `POST /api/v1/devices/{id}/query` dispatches and waits up to 20 seconds for
  the answer, gated on `investigatorOr403` — every role but auditor, the same boundary
  triaging an incident already draws, because this is an investigative action, not a fleet
  configuration change. A device that does not answer in time reports `"pending"`, not an
  error: the command stays queued for whenever it next polls. A **Query** button sits
  next to the existing device lifecycle actions on the Devices page, open to the same
  roles.
- **Not built:** the fleet-wide "asked 500 devices, got 480 back within 30 seconds"
  aggregation model — today's console dispatches to one device and waits on that one
  answer. Fanning a query out across a fleet and collecting partial results is a different,
  larger piece of console UI and does not change anything about the protocol underneath it,
  so it is left for when there is a second query table worth asking a fleet about at once.
- Tested end to end at every layer: the notifier's Wait/Notify semantics and the
  cross-replica poller against a real Postgres, the agent-facing long-poll and result
  handlers over real mTLS (queued-before-poll, wakes-on-arrival, tenant scoping, a forged
  device id answering another device's command), the console dispatch endpoint's role gate
  and its wait-then-read-back behaviour including the pending-timeout path, and a real
  agent answering `device_info` and reporting errors for an unknown table or an
  unimplemented command kind.

### Overview dashboard: a time range and a "needs you" strip
The dashboard's headline numbers were a fixed last-24-hours view, which answers "is today
unusual" only if yesterday was normal. `GET /api/v1/summary` now takes
`?range=24h|7d|30d`:

- **Windowed figures move with the range:** `events_day` and `events_block_day` keep
  their names and JSON keys (the console reads them whatever the window) and cover the
  echoed `range`. Two fields exist only on a ranged response: `incidents_opened`,
  incidents first seen inside the window — the rate work arrives at, as opposed to
  `incidents_open`, the backlog — and `events_series`, one event count per bucket oldest
  first: 24 hourly points over a day, 7 or 30 daily ones otherwise, zeros where nothing
  happened, the last bucket partial because it ends now.
- **Fleet-health figures do not:** `devices_seen_today` stays a 24-hour fact and
  `incidents_resolved_week` a 7-day one. A 30-day view of events is not a request to call
  a laptop that last spoke three weeks ago "reporting".
- **Without the parameter the response is byte-for-byte what it was** — no `range`, no
  series — so a wall display or a script that reads the old shape keeps working. An
  unrecognised value is a 400, not a silent fall-back to a day.
- Every role reads it, as before: the dashboard is the first page after sign-in.
- Tests: an event three days old is outside the default day and inside the week and lands
  in the right bucket of the series; the default response carries none of the new keys;
  bad values are rejected; tenant B sees none of tenant A's events over any window.

The console (`web/console/src/pages/Dashboard.tsx`, pure logic in
`src/lib/dashboard.ts`) puts a 24 h / 7 d / 30 d segmented control in the page head beside
an "Updated … · polls every 30 s" stamp and a Refresh button, draws `events_series` as a
line with a labelled y-axis (a round number at or above the peak, its half, zero) and
gridlines, and names the peak bucket. Above the tiles, a **Needs you** strip lists what
wants a decision, worst first, each row linking to its page: overdue incidents (from the
summary, naming the longest-overdue ones the page has already loaded), a failing SIEM
destination (last error newer than last success, from `GET /api/v1/siem`), a halted
rollout (`GET /api/v1/rollouts`), devices that have not checked in today, and enrollment
tokens still usable with seats open (`GET /api/v1/enrollment-tokens`). All of those are
lists the console already fetches for their own pages; a feed that fails to load drops its
row rather than the strip.

### Devices page: a row actions menu and a detail drawer
Three service buttons per row made that column the widest thing on the page and put
"Retire" one slip away from "Query" on every line. Each row now has one ⋯ button
(`aria-haspopup="menu"`, `aria-expanded`) opening a `role="menu"` of real buttons:
**View details**, **Copy device id**, **Query device info** (every role but auditor, live
machines only), **Make a pilot machine** / **Remove from pilot** (administrators; the pin
control left the ring column for the same width reason), then behind a rule **Revoke
certificates…** and **Retire…** in the critical colour, which open the existing inline
reason prompt; a retired machine offers **Reinstate** instead. Which items a role gets on
which device state is decided in `src/lib/deviceActions.ts`, with tests per role and state.
Arrow keys, Home and End move focus and wrap; Esc closes and returns focus to the trigger;
Tab or a click anywhere else closes. There is deliberately no Quarantine or Release item:
quarantine is a derived state (sixty days of silence) that lifts by itself on the next
check-in, and the server has no endpoint that would make such an item do anything.

An **All columns** chip restores the Agent and Bundle columns, hidden by default
(`table[data-compact]`) so the health badges fit a laptop screen. Clicking a hostname or
**View details** opens a drawer beside the table — the same sticky, scrolling panel the
incident list uses — with every field the row has plus the full device and machine ids
(with a copy control), the spool in bytes, who retired the machine and why, and the live
certificate count read fresh from `GET /api/v1/devices/{id}`. The device page
lists check-ins (`GET /api/v1/devices/{id}/checkins`): time, agent version
and policy version, one row an hour unless a version changes, kept for the
tenant's event window. The list drawer still shows the latest time only.

### Check-in history
`device_checkins` (0373), recorded from the agent heartbeat. The device page
lists the time, the agent version and the policy bundle version. A beat that
repeats those versions inside an hour is not stored. The retention sweep
deletes rows older than the tenant's event window, the same cutoff events use.

### Quiet devices
Home counts machines that are not healthy and names the reason: no heartbeat
(no check-in since yesterday, and a separate count for 60 days), uninstalled,
or retired. Each count opens the Devices list already filtered to that
reason. An enrolled machine that is still checking in is not in these
counts. There is no second heartbeat history; the device page's check-in
list is the record of beats that were kept.

### Discovery exclusions
Data at rest can name directories the scan does not enter: a directory
name, skipped wherever it appears, or a path and everything under it. A
pattern that would skip a whole disk is refused. The list is carried in
the next published policy bundle. The scan already resumes from a
checkpoint, limits how fast it reads, and pauses while the machine is in
use. It still reads only files on the endpoint. Network shares, mail
stores and databases are not scanned.

### Asset discovery for unmanaged devices
`[x]` for the MDM unmatched-hostname slice. A successful Intune/Jamf read now persists
hostnames that matched no enrolled device (`mdm_unmanaged`, migration `0395_mdm_unmanaged.sql`,
`GET /api/v1/mdm/unmanaged`). That is "seen in the customer's MDM, not enrolled here" —
the gap an operator can act on without pretending this product is a network scanner.
LAN ARP/DHCP neighbor discovery from an enrolled probe remains unbuilt.

### Coverage from every source, including an active network scan
Added December 2026 (PRD 33, migration 0480). Opt-in active discovery from designated
agents: private subnets the device is on only, at most a /22 and 1,024 addresses per run,
ICMP echo and a bare TCP connect to a few management ports, rate-limited, then the ARP
table. DHCP lease imports (ISC dhcpd, Windows DHCP export, CSV) and the SCCM administration
service as sources. Coverage gaps per device. Not yet run against a live network.

### Antivirus and EDR coexistence
Added December 2026 (Rule 22). Published, versioned exclusion lists per OS
([AV_EXCLUSIONS.md](../AV_EXCLUSIONS.md)) in Defender, CrowdStrike, SentinelOne, Sophos,
Trend Micro and Symantec shapes; the agent reports AV/EDR products and Defender's missing
exclusions as a coverage gap.

### Agent budgets, offline buffer and minimum version
Added December 2026 (Rules 3 and 21). A 5-minute heartbeat with jitter; CPU and memory
budgets gated in CI (under 2% steady, 15% of a core while scanning, 200 MB); below-normal
priority, pause on battery and while the user is active, metered networks respected; an
offline buffer of at least 7 days or 500 MB in which block and quarantine events are never
evicted and every loss is counted; a minimum supported agent version per platform and per
workspace.

## Partial

### YARA/IoC-based malware detection, continuous scanning
Stay `[~]`. Needs a YARA rule engine embedded in or callable from the agent, and a
rule-distribution mechanism analogous to the existing signed detector content packs
([01-detection-classification.md](01-detection-classification.md)) — the same trust model,
a different rule format and a different trigger (continuous background scan rather than
inline content inspection). Out of the current product boundary; endpoint AV/EDR remains
the customer's adjacent tool.


## Related pillars

- [02-data-channels.md](02-data-channels.md) — the collector framework this pillar extends
  for a different purpose
- [08-vulnerability-patch-management.md](08-vulnerability-patch-management.md) — consumes
  the same scheduled-inventory data (installed software + version) for CVE matching, a
  different consumer of the same underlying fact, now shipped and ready to read from
- [07-device-management-mdm-uem.md](07-device-management-mdm-uem.md) — a device's
  inventory is also exactly what an MDM integration would want to read posture from
