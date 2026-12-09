# DSS One PRD (2026-12-03) — gap audit against the code, 2026-12-09

Checked against the code on `main` at 0784d214 (docs were not trusted). Built = done; Partial = some sub-items; Missing = none found. Future items (Part W, 53, mobile, OCR/ML, Package Hub) are out of scope.

## The headline

1. **Windows and macOS do not block inline yet.**
   - The Windows minifilter and the macOS Endpoint Security extension now **build in CI** (shims.yml, green on 2026-12-09):
     - the WDK build with code analysis and /WX produces `dssonefilter.sys` and a stamped INF, which passes the x64 `infverif`;
     - the macOS host app and extension build with Xcode.
   - Neither is signed or loaded. Until they are, file, USB, Bluetooth, print-block and app control are monitor-only (or absent) on Windows and macOS, and only Linux (fanotify) enforces.
   - This contradicts the "Full" cells in Part M.
   - The remaining steps are a person's:
     - Microsoft: filter altitude, EV certificate, attestation signing;
     - Apple: ES entitlement, Developer ID, notarization.
     - See `docs/ENFORCEMENT_SHIMS.md`.
2. **macOS OS patching through MDM is missing** (P0 decision Q-01 says discovery in P0, install in P1). Discovery works; install does not.
3. **Performance and scale targets are not gated.** No CI gate on CPU% or RSS. The heartbeat is 3 min (PRD: 5). The policy SLO is 15 min (PRD: 5). Availability is 99.5% (PRD: 99.9%). The DLP latency gate is 400 ms (PRD: 100 ms). No 100k simulation, soak or chaos tests. No RPO/RTO.

## P0 gaps (foundation)

| Area | Gap |
|---|---|
| Part M / Rule 15 | Inline enforcement on Windows and macOS (shims built, signed, loaded); Part M matrix should say "monitor" until then |
| 37 True file type | Content-based type is detected (`extract/disguise.go`) but there is no file-type policy condition |
| 38 Privacy | Reveal is one analyst, not four-eyes; no monitoring-scope exclusions; no hash-only evidence level; no DPDP records of processing |
| ~~6 Patch record~~ | ~~CVEs, reboot requirement and declared recovery method are not in the signed package record~~ Closed (c1ba691b): see Closed below |
| 33 Coverage | No active network discovery scan (passive ARP only); SCCM and DHCP only through CSV |
| ~~34 Mass rollout~~ | ~~No PAC proxy support; no Ansible~~ Closed (7123aeb1, 75dd5ec7): see Closed below |
| ~~50 Event envelope~~ | ~~Missing correlation ID, severity, source component, OS, provenance~~ Closed: see below |
| Rule 21 / Part L | CPU and RSS budgets not gated in CI; NFR constants differ from Part L |
| Rule 22 | AV/EDR coexistence not tested automatically; no published exclusion lists |
| Rule 3 | Offline buffer is 500 MB but has no 7-day guarantee; low-priority events can be dropped when full |

### Closed

- **6 Patch record** (c1ba691b). Manifest schema 2 signs `cves`, `reboot` (none / may / always / unknown) and `recovery` {method, limitations} per package; schema 1 bundles still verify and show their recovery as "not declared". Acquisition fills them from MSRC (CVEs, RestartRequired), the Update Catalog (reboot behaviour), winget return codes and Linux package names; the build fills the rest from the kind. Stored by intake (migration 0460), returned by the API, shown in the approval queue and its confirmation (Rule 6), used to block rollbacks a bundle does not declare, to warn when a restart-needing package meets reboot policy "never", and in compliance for installed patches awaiting a pending restart. Left out: the agent does not yet report reboot needs per package, and non-Microsoft sources rarely state a reboot requirement (shown as unknown).
- **34 PAC proxy** (7123aeb1). `-proxy pac:<url>` or `wpad`, plus the Windows WinHTTP / AutoConfigURL and macOS `scutil` auto-config; pure-Go sandboxed PAC evaluator; fallbacks probed in order; DIRECT then the static proxy when the PAC is unavailable. Left out: DHCP-based WPAD (option 252) and per-user (HKCU) PAC settings.
- **34 Ansible** (75dd5ec7). `deploy/ansible` role and playbook install the .deb/.rpm and enrol idempotently from a vaulted variable; `deploy/ansible_test.go` validates the YAML, required variables and secret handling. Not run against a live fleet.

## P1 gaps

**DLP (Parts A, S)**
- 2.7 Cloud/SaaS DLP: **missing** (no Graph, Google Drive, Dropbox or Box connectors).
- 1.1 Discovery: endpoint-only. No cloud, DB, repository or email connectors; no ownership, access history, exposure, or stale/duplicate data detection; rescans are full rewalks.
- 2.4 Print: observe-only on Windows; nothing on Linux or macOS; the watermark depends on the unbuilt driver.
- 2.9 and 37: screen capture, Bluetooth and messaging apps are Linux only. No RDP clipboard, FTP/SFTP or VDI controls. No print-to-PDF handling.
- 3.1 and 3.2 Policy: no conflict detection or scheduled activation. No time, business-hours, network, location, risk or device-compliance conditions.
- 1.4 Classification: no inheritance, propagation, review or approval, expiry or history.
- 4 and 5 Incidents and insider risk: no repeat-offender tracking or cross-channel correlation. ~~Lifecycle lacks triaged, escalated, closed and reopened.~~ (closed, see below)
- 39 Discovery remediation: no bulk or dry-run, no move or delete-with-approval, no owner workflow, no undo.
- 40 Self-service: no end-user request portal; no WCAG checks; Hindi coaching only.

**Patch (Parts B, T, 35)**
- ~~7.5 Windows: no WUfB or SCCM integration; WSUS is a listing only.~~ Closed (959ac5eb), see "Closed since this audit".
- ~~7.6 Linux: no repository-driven upgrades or live patch; Snap and Flatpak are inventory only.~~ Closed (959ac5eb).
- ~~7.12 and 7.13 Drivers and firmware: Windows only.~~ Closed (959ac5eb).
- 7.10, 7.11, 7.14, 7.15, 7.16: DB, middleware, microcode, hypervisor and network-device patching are missing.
- 7.17 and 7.18 Containers and cloud: read-only inventory with no remediation.
- ~~7.20 CIS baselines and drift: missing.~~ Closed (959ac5eb, ae4545f0).
- ~~9.3 Risk ranking: does not use asset criticality, CVSS or EPSS.~~ Closed (42dada8a).
- 10.3 and 10.4: no holiday calendars or blackouts; no pre/post install scripts.
- 22: no failure classification, retry backoff, dead-letter queue or diagnostics bundle; no global or per-device emergency stop.
- 35: no Wake-on-LAN or nearest-source selection.
- 41 Disk encryption: status only. No key escrow, no enforcement, not an input to DLP.
- 42: no self-service app catalogue; no required-vs-available.
- 43: no restart prompt on macOS or Linux; no call detection.
- 44: no vendor or product rules; no Patch Tuesday trigger.

**Platform (Parts C, D, R, U)**
- 11, 15: no dynamic device groups. No business units, departments or locations as structure. No quotas.
- 12 App control: Linux only and block-list only. No publisher trust, no allow-list mode, no local admin monitoring.
- 13, 14 Servers and K8s: no dependency mapping, cluster-aware rolling, LB coordination, image vulnerabilities or SBOM.
- 16 Identity: no LDAP/AD sign-in; no general JIT access; no login-history view.
- 17 Approvals: two-person only. No multi-level, parallel, SLA, reminders or resubmission; no USB, driver or firmware approval types.
- 18 Automation: no scheduled or conditional workflow builder; 3 tiers instead of R0–R4.
- 19 Reports: compliance reports only. No executive or operational reports, no custom builder, no Excel export.
- 20 Integrations missing: Defender, SentinelOne, Wazuh, Elastic, QRadar, Freshservice, Zendesk, VMware, Hyper-V, Proxmox, Zabbix, OAuth API clients, event streaming.
- 36 Self-hosted: no Helm chart, appliance image, sizing guide, upgrade with rollback, or support bundle.
- 46, 47: no consented support bundles; no "Unified" edition SKU.
- Part G: the console has 6 sections against the PRD's 11. Missing: Security Operations, Automation (workflow builder), Integrations and Administration as their own areas, Platform Operations health pages, and the self-service portal in the navigation.

**Reliability and release (Parts E, F)**
- 23, 24: no circuit breakers, Idempotency-Key, feature flags, job leases, priorities, per-tenant fairness, or queue-depth alerts for patch jobs.
- 25, 28: PITR, replication and HA exist only as untested docs; no region failover.
- 26, 31: no two-person release approval, HSM, release channels or migration approval; DAST is unauthenticated and non-blocking; no pen test.
- 21: no minimum agent version enforced; no CPU priority; no metered-network or idle awareness; no macOS agent CI.

## Built and solid (for balance)

- Policy bundles: signed, last-known-good and offline (3.4); actions (3.3); AI/GenAI DLP (2.8); git push control; encrypted-file policy.
- Patch lifecycle: state machine, verification, rings, auto-pause, halt, two-phase install, rollback.
- Vulnerability intelligence: CVSS, EPSS, KEV, deadlines, exceptions.
- Distribution: vendor-first downloads, relays, gateways, peer sharing.
- Fleet: clone/VDI identity (32); MSSP hierarchy (45); support access grants.
- Agent: tamper protection; durable spool; signed self-update with rollback.
- Platform: tenant isolation with RLS and tests; hash-chained audit; SBOM and provenance; restore drill in CI.
- Patch tests: duplicate and interrupted-install tests.

## Closed since this audit

- **50 Event envelope** (branch `worktree-agent-af5b5d1809ee1abec`). Protocol schema 2 adds `correlation_id`, `severity`, `source_component`, `os`, `os_version` and `provenance` to `protocol.Event`. The agent sets one correlation id per user action (`agent/decision/correlate.go`: same channel, operation, user, process and destination within a 10 s idle gap and 5 min span, or the producer's own id), stamps the collector or channel as the source, and its OS. Ingest keeps schema 0/1 events working, derives severity from verdict and label (raised to the risk band; a policy's configured severity wins), refuses an agent's `admin_entered`, and fills the OS from the device record (migration 0450, indexed correlation id). Carried to the console (event detail, "one of N events in this action" on the event and incident views, `GET /api/v1/correlations/{id}/events`), CEF, Sentinel (new columns in `deploy/sentinel`), Splunk, LogScale and the webhook sink, the log lake, and the `incident.created` webhook.
- **51 Incident lifecycle** (same branch). Statuses `triaged`, `escalated` and `closed` added beside `new`, `investigating`, `waiting` and `resolved` (migration 0451). Assigned stays a field (`assigned_to`), not a status: assigning a new or triaged incident moves it to investigating. One server-side transition table (`store/incident_lifecycle.go`) governs the console, bulk, SIEM inbound and ticket paths; a refused move is 409 `invalid_transition` with the allowed moves. Reopening (resolved or closed back to an open status, by an analyst, a new event or a SIEM alert) increments `reopen_count` and is marked on the history row. `incident_status_history` records every transition with actor and reason (trigger, append-only). A closed false positive keeps its resolution and tuning note (`fp_detector`, `fp_cause`) and still feeds the tuning view. Console: new status tabs and filters, a status menu driven by the server's allowed moves, and a status history card.
- **7.5 Windows** (959ac5eb, console ae4545f0). Windows Update for Business: the tenant sets quality and feature deferrals per fleet ring (Patches, Automation; migration 0510); each Windows device gets its ring's values in the signed ops document and writes the documented Windows Update policy values (DeferQualityUpdates / DeferFeatureUpdates and their periods), removing only what it wrote when turned off; it reports the values in force and whether DSS One, someone else or nobody set them (inventory kind `wufb`). WSUS beyond listing: Windows Update items now carry the WUA update id, and an administrator brings one in as a native package (`windows_update`); the agent installs it through the Windows Update Agent from the device's own WSUS or Microsoft Update, verifies it on a fresh WUA search and by KB in inventory, and never accepts licence terms. ConfigMgr: the agent reports the client (version, site) and the updates ConfigMgr has deployed to it; DSS One never installs a KB ConfigMgr deployed to that device, and with "leave OS patches to ConfigMgr" it skips cumulative updates, feature upgrades and Windows Update installs on devices with the client (targets not applicable with the reason; the device state carries `managed_by: configmgr`, not yet shown on the device page). Left out: WUfB target release version, pause and preview-build policies; ConfigMgr co-management workloads (Intune) are not read.
- **7.6 Linux** (959ac5eb). Repository-driven upgrades: "upgrade package X to version Y from the configured repositories" is a native package (`POST /api/v1/patch/native-packages`, or "Bring in" on the repository-updates panel) for apt, dnf, yum and zypper; the agent runs the manager non-interactively, upgrade-only, pinned to the version, and reports installed only when dpkg/rpm shows exactly that version (Rule 1). Snap and Flatpak: `snap refresh --revision` and `flatpak update --commit` to a pinned revision or commit, verified by the revision/commit read back (inventory now carries both). Live patch: Canonical Livepatch and kpatch state and the CVEs an applied live patch fixes are inventory; a missing kernel package whose CVEs are all live-patched counts as covered in compliance (listed in the device state as `livepatched`) while still shown as not installed; the console does not show live-patch state on the device page yet. Left out: apk and pacman native installs; snap/flatpak "available update" discovery (it needs the network), so their pins are typed in.
- **7.12 and 7.13 beyond Windows** (959ac5eb). Linux firmware through fwupd: devices and versions (`fwupd:<device id>` firmware items) and the releases fwupd's local metadata offers are inventory; an approved native `fwupd` package installs the pinned version (`fwupdmgr install <device> <version>`) only when the device is dual-image or the package declares vendor recovery, only on AC power with at least 30% charge (an unknown power state waits), and is installed when fwupd reports the version or pending a restart for a capsule. macOS firmware (system firmware, OS loader, SMC) is inventory only: Apple ships it with macOS updates. Linux drivers: loaded kernel modules (`kmod`) and DKMS modules with their kernel and state (`dkms`) are inventory. Left out: fwupd needs a version new enough for `install <device> <version>` (fwupd 1.9.x); the agent does not refresh LVFS metadata itself.
- **7.20 Configuration baselines** (959ac5eb, console ae4545f0). A fixed catalogue of checks per OS (`internal/baseline`) with a built-in Level 1 subset (Windows: firewall on for every profile, SMBv1 off, screen lock, minimum password length, BitLocker, Automatic Updates not disabled; Linux: SSH root login off, host firewall, pam_pwquality minlen, root on dm-crypt, automatic updates; macOS: application firewall, Gatekeeper, FileVault, automatic update checks, SSH root login). Baselines per OS or device group (migration 0511) reach devices in the signed ops document; the agent (`agent/osbaseline`) evaluates every 4 hours and reports; each change of result is kept as drift. Remediation runs only for an order an administrator with `baseline.manage` approved for named devices with a reason (audited), once, and is "applied" only when the rule passes when read again; the device records the previous value and a rollback order restores it. Console: Devices > Baselines with per-rule and per-device compliance, drift and approved changes. Configuration, never patches (Rule 12). Left out: no remediation for disk encryption (needs key escrow) or turning a Linux firewall on (can cut off remote access); no notification on drift yet; not a complete or certified CIS benchmark.
- **9.3 Risk ranking** (42dada8a). A documented 0-100 priority score per patch (`server/patch/priority.go`): known exploited 30, CVSS 25 (vendor severity stands in when none is imported), EPSS 20, the criticality of the most critical device missing it 15 (unset counts as medium), devices missing it 10 on a log scale. Known-exploited rows still lead by CISA due date, then the score orders the list. The console shows the score with its parts and sorts by it.
