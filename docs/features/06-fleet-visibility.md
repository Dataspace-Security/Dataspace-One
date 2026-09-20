# Fleet visibility & endpoint security (the osquery/Fleet shape)

The collector framework (`internal/agent/collectors`, one Go interface, per-OS
implementations) is the right foundation for this pillar, and its first slice — scheduled
software inventory — now uses it for something beyond the decision loop for the first time:
answering what a device currently has on it, not just what moved through it.

## Status

| Status | Items |
| --- | --- |
| Shipped | 1 |
| Not started | 4 |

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

## Not started

### File-integrity monitoring
A new collector watching a configured set of paths for unauthorised change — distinct
from the existing file-activity collector, which reports every write for policy
evaluation; FIM is specifically about a small, security-critical path set (system binaries,
configuration files) where *any* unexpected change is itself the signal, independent of
content.

### Live ad-hoc query
osquery's actual headline feature: ask a specific device a specific question right now.
Deliberately sequenced after scheduled inventory, which is lower-risk and covers most real
usage. Needs a request/response dispatch protocol over the existing long-poll or a new
channel, a bounded and safe query surface (not arbitrary SQL against the device — a
fixed, extensible set of query "tables" the agent knows how to answer, the same
discipline osquery itself uses), and a timeout/aggregation model in the console for
"asked 500 devices, got 480 answers back within 30 seconds."

### YARA/IoC-based malware detection, continuous scanning
Needs a YARA rule engine embedded in or callable from the agent, and a rule-distribution
mechanism analogous to the existing signed detector content packs
([01-detection-classification.md](01-detection-classification.md)) — the same
trust model, a different rule format and a different trigger (continuous background scan
rather than inline content inspection).

### Asset discovery for unmanaged devices
Devices on the network that have not enrolled. Needs a network-scanning or ARP/DHCP-lease
observation mechanism run from an already-enrolled device or a dedicated network probe,
since an unmanaged device by definition runs no agent to self-report.

## Related pillars

- [02-data-channels.md](02-data-channels.md) — the collector framework this pillar extends
  for a different purpose
- [08-vulnerability-patch-management.md](08-vulnerability-patch-management.md) — consumes
  the same scheduled-inventory data (installed software + version) for CVE matching, a
  different consumer of the same underlying fact, now shipped and ready to read from
- [07-device-management-mdm-uem.md](07-device-management-mdm-uem.md) — a device's
  inventory is also exactly what an MDM integration would want to read posture from
