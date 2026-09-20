# Fleet visibility & endpoint security (the osquery/Fleet shape)

**Chosen as the next pillar to build.** Nothing in this file exists in code today. The
collector framework (`internal/agent/collectors`, one Go interface, per-OS implementations)
is the right foundation to extend, but everything it produces currently feeds the decision
loop and nothing else — no part of this agent answers an ad-hoc question about a device's
current state the way Fleet or osquery does.

## Status

| Status | Items |
| --- | --- |
| Shipped | 0 |
| Not started | 5 |

## Not started

### Scheduled inventory
**Recommended first slice.** OS version, installed software, hardware facts, reported on a
cadence and stored per device, searchable in the console. This is the Fleet/osquery-class
feature that is actually used day to day, versus live query, which is the
incident-response minority case — Fleet's own usage data backs this ordering, not just a
guess here.

Sketch of what it needs:

- **Agent side:** a new package alongside `internal/agent/discovery` (the closest existing
  analog — a periodic, checkpointed background job), gathering a bounded set of facts.
  Cross-platform enumeration is inherently OS-specific (Windows registry `Uninstall` keys,
  macOS `/Applications` + `pkgutil`, Linux `dpkg`/`rpm`), so this follows the repo's
  existing convention of a portable interface with per-OS `_windows.go`/`_darwin.go`/
  `_linux.go` implementations, tested the same way the USB identity parser is: the pure
  parsing/formatting logic exhaustively, the OS-native gathering compiled and vetted, not
  executed here.
- **Wire protocol:** a new `protocol.Inventory` type (mirroring `protocol.Finding`'s
  shape — no device ID on the payload itself, taken from the certificate) and a new agent
  API endpoint, not reused from the heartbeat (which is deliberately small and
  liveness-shaped) or from the discovery-finding upload (which is about content on disk,
  not the device itself).
- **Storage:** a new store table, `device_inventory` or similar, one row per device per
  fact category, upserted on each report — not an append-only event log, since this is
  current state, not history.
- **Console:** a new tab on the device detail page, plus a fleet-wide search page.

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
  different consumer of the same underlying fact
- [07-device-management-mdm-uem.md](07-device-management-mdm-uem.md) — a device's
  inventory is also exactly what an MDM integration would want to read posture from
