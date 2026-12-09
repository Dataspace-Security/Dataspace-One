# DSS One PRD (2026-12-03) — gap audit against the code, 2026-12-09

Checked against the code on `main` at 0784d214 (docs were not trusted). Built = done; Partial = some sub-items; Missing = none found. Future items (Part W, 53, mobile, OCR/ML, Package Hub) are out of scope.

## The headline

1. **Windows and macOS do not block inline yet.** The Windows minifilter and the macOS Endpoint Security extension are written but not built or signed. The shims CI run on 2026-12-09 failed on Windows (WDK runner: `InfVerif.dll` not found; `vcruntime.h` warning C2220 treated as an error) and was cancelled on macOS. Until both are built, signed and loaded, file, USB, Bluetooth, print-block and app control are monitor-only (or absent) on Windows and macOS. Only Linux (fanotify) enforces. This contradicts the "Full" cells in Part M and needs Microsoft (altitude, EV, attestation) and Apple (ES entitlement, Developer ID, notarization) steps that only a person can do.
2. **macOS OS patching through MDM is missing** (P0 decision Q-01 says discovery in P0, install in P1). Discovery works; install does not.
3. **Performance and scale targets are not gated.** No CI gate on CPU% or RSS. The heartbeat is 3 min (PRD: 5). The policy SLO is 15 min (PRD: 5). Availability is 99.5% (PRD: 99.9%). The DLP latency gate is 400 ms (PRD: 100 ms). No 100k simulation, soak or chaos tests. No RPO/RTO.

## P0 gaps (foundation)

| Area | Gap |
|---|---|
| Part M / Rule 15 | Inline enforcement on Windows and macOS (shims built, signed, loaded); Part M matrix should say "monitor" until then |
| ~~37 True file type~~ | Closed: `file: {true_type, disguised}` policy condition, evaluated on the endpoint and shown on events and incidents (see "Closed since the audit") |
| ~~38 Privacy~~ | Closed: four-eyes reveal, monitoring-scope exclusions, hash-only evidence, records of processing, evidence views audited (see "Closed since the audit") |
| 6 Patch record | CVEs, reboot requirement and declared recovery method are not in the signed package record |
| 33 Coverage | No active network discovery scan (passive ARP only); SCCM and DHCP only through CSV |
| 34 Mass rollout | No PAC proxy support; no Ansible |
| 50 Event envelope | Missing correlation ID, severity, source component, OS, provenance |
| Rule 21 / Part L | CPU and RSS budgets not gated in CI; NFR constants differ from Part L |
| Rule 22 | AV/EDR coexistence not tested automatically; no published exclusion lists |
| Rule 3 | Offline buffer is 500 MB but has no 7-day guarantee; low-priority events can be dropped when full |

## P1 gaps

**DLP (Parts A, S)**
- 2.7 Cloud/SaaS DLP: **missing** (no Graph, Google Drive, Dropbox or Box connectors).
- 1.1 Discovery: endpoint-only. No cloud, DB, repository or email connectors; no ownership, access history, exposure, or stale/duplicate data detection; rescans are full rewalks.
- 2.4 Print: observe-only on Windows; nothing on Linux or macOS; the watermark depends on the unbuilt driver.
- 2.9 and 37: screen capture, Bluetooth and messaging apps are Linux only. No RDP clipboard, FTP/SFTP or VDI controls. No print-to-PDF handling.
- 3.1 and 3.2 Policy: no conflict detection or scheduled activation. No time, business-hours, network, location, risk or device-compliance conditions.
- 1.4 Classification: no inheritance, propagation, review or approval, expiry or history.
- 4 and 5 Incidents and insider risk: no repeat-offender tracking or cross-channel correlation. Lifecycle lacks triaged, escalated, closed and reopened.
- 39 Discovery remediation: no bulk or dry-run, no move or delete-with-approval, no owner workflow, no undo.
- 40 Self-service: no end-user request portal; no WCAG checks; Hindi coaching only.

**Patch (Parts B, T, 35)**
- 7.5 Windows: no WUfB or SCCM integration; WSUS is a listing only.
- 7.6 Linux: no repository-driven upgrades or live patch; Snap and Flatpak are inventory only.
- 7.12 and 7.13 Drivers and firmware: Windows only.
- 7.10, 7.11, 7.14, 7.15, 7.16: DB, middleware, microcode, hypervisor and network-device patching are missing.
- 7.17 and 7.18 Containers and cloud: read-only inventory with no remediation.
- 7.20 CIS baselines and drift: missing.
- 9.3 Risk ranking: does not use asset criticality, CVSS or EPSS.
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

## Closed since the audit

- **37 True file type (P0).** `extract.TrueType` names the type a file's bytes show from a closed vocabulary; `policy.FileSel` (`file: {true_type: [...], disguised: true|false}`) matches it and a name that claims another type. The agent types every file it reads, and the first 64 KB of a file it would otherwise skip when a policy asks; events carry `true_type` and `disguised` (migration 0440), the simulator replays them, and the console policy editor and the event and incident views show them. Commit ff364684.
- **38 Privacy (P0).**
  - Hash-only evidence level: `capture_evidence: hash` keeps per-detector counts and the content's SHA-256, no fragment of any value. Commit ad44f598.
  - Four-eyes reveal: request by one member, approval by a different one, time-boxed, audited on both acts; on by default with pseudonyms; owner-only switch (migration 0441). Commit a6caa8c2.
  - Monitoring-scope exclusions: folders, site patterns and weekly windows, in the signed bundle; the agent skips observation, not just upload (migration 0442). Commit 51684c6c.
  - Records of processing: `GET /api/v1/privacy/records-of-processing` (JSON, CSV) generated from the workspace's settings, and a console section. Commit a1d1db08.
  - Evidence views audited: match evidence, AI transcripts and retrieved files are each audited on success and refusal; no unaudited path was found, and a regression test now covers all three.

