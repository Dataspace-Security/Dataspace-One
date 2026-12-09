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
3. **Performance and scale targets are partly gated.** ~~No CI gate on CPU% or RSS. The heartbeat is 3 min (PRD: 5). The policy SLO is 15 min (PRD: 5). Availability is 99.5% (PRD: 99.9%). The DLP latency gate is 400 ms (PRD: 100 ms). No RPO/RTO.~~ Closed 2026-12-09 (see "Closed" below): CPU/RSS gate in CI, 5-minute heartbeat, 5-minute policy SLO, 99.9%, 100 ms inline gate per channel, RPO 15 min / RTO 4 h stated. Still open: no 100k simulation, soak or chaos tests; the 100 ms inline target is not met for a large file that is nothing but identifiers (about 100 ms at p95 on two cores for 256 KB; gated at 200 ms, cause written down in `internal/agent/decision/inline_budget_test.go`); RPO/RTO are targets until a drill measures them.

## P0 gaps (foundation)

| Area | Gap |
|---|---|
| Part M / Rule 15 | Inline enforcement on Windows and macOS (shims built, signed, loaded); Part M matrix should say "monitor" until then |
| 37 True file type | Content-based type is detected (`extract/disguise.go`) but there is no file-type policy condition |
| 38 Privacy | Reveal is one analyst, not four-eyes; no monitoring-scope exclusions; no hash-only evidence level; no DPDP records of processing |
| 6 Patch record | CVEs, reboot requirement and declared recovery method are not in the signed package record |
| 33 Coverage | No active network discovery scan (passive ARP only); SCCM and DHCP only through CSV |
| 34 Mass rollout | No PAC proxy support; no Ansible |
| 50 Event envelope | Missing correlation ID, severity, source component, OS, provenance |
| ~~Rule 21 / Part L~~ | ~~CPU and RSS budgets not gated in CI; NFR constants differ from Part L~~ Closed, see below |
| Rule 22 | AV/EDR coexistence not tested automatically; no published exclusion lists |
| ~~Rule 3~~ | ~~Offline buffer is 500 MB but has no 7-day guarantee; low-priority events can be dropped when full~~ Closed, see below |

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
- 21: ~~no minimum agent version enforced; no CPU priority; no metered-network or idle awareness;~~ (closed, see below) no macOS agent CI.

## Closed

Agent reliability, Parts L / I / E and Rules 3 and 21 (2026-12-09; commits ec2bea4e, 28723138, 885dc519, b4d57f51, 390769e5 and the docs commit after them):

- **Heartbeat 5 min with jitter** (`agentapi.HeartbeatInterval`, `config.DefaultHeartbeatInterval`), +/-20% per beat. The missed-check-ins alert still fires after **3 missed beats**; its allowance now includes the jitter of those beats (19 min at the default, `coverage.MissedAfter`).
- **Policy propagation p95 under 5 min**: delivery was already a long-poll woken on promotion (30 s recheck across replicas); a failed poll now retries within a minute instead of backing off to five (`policyRetryMax`). `docs/SLO.md` targets 5 min.
- **Availability 99.9%, RPO 15 min, RTO 4 h** stated in `docs/SLO.md`, with how each is met and what is not yet measured.
- **CI performance gates** (the "Agent budget gate" step): inline decision p95 under 100 ms per inline channel (`TestAgentInlineDecisionBudget`); the dense worst case tightened from 400 to 200 ms (`TestAgentDecisionBudget`); process CPU under 2% steady and under 15% of a core while scanning, RSS under 200 MB (`internal/agent/budgetgate`); the duty cycle on real CPU (`internal/agent/throttle`). Hot-path work behind them: linear overlap resolution and chunked dense-text matching in `internal/detection` (dense p95 175 -> about 100 ms).
- **CPU throttling and awareness** (`internal/agent/throttle`): below-normal process priority; scans on a background-mode thread (CPU and I/O); a duty-cycle limiter at 10% of a core; pause on battery and while the user is active (logind / WTS / HIDIdleTime; capped at 4 h); metered networks hold patch payloads of 5 MB or more and agent updates (NetworkManager, INetworkCostManager; macOS sees only tethered phones -- Wi-Fi Personal Hotspot and Low Data Mode need Network.framework through cgo, which the agent does not use).
- **Offline buffer**: at least 7 days or 500 MB, whichever first; nothing expires by age; lowest value evicted first (telemetry with nothing found, then logged findings, then warnings; block and quarantine never); every loss -- evicted, refused, unreadable, unwritable -- counted in a ledger on disk that survives restarts and reaches the server as a record (`device_event_drops`, 0470; `GET /api/v1/devices/{id}/event-drops`).
- **Minimum supported agent version**, platform-wide (`-min-agent-version`) and per tenant (coverage settings, 0471): agents below it are told to update on every heartbeat (and update even on a metered network) and are shown with the critical `unsupported_agent` coverage gap.

## Built and solid (for balance)

- Policy bundles: signed, last-known-good and offline (3.4); actions (3.3); AI/GenAI DLP (2.8); git push control; encrypted-file policy.
- Patch lifecycle: state machine, verification, rings, auto-pause, halt, two-phase install, rollback.
- Vulnerability intelligence: CVSS, EPSS, KEV, deadlines, exceptions.
- Distribution: vendor-first downloads, relays, gateways, peer sharing.
- Fleet: clone/VDI identity (32); MSSP hierarchy (45); support access grants.
- Agent: tamper protection; durable spool; signed self-update with rollback.
- Platform: tenant isolation with RLS and tests; hash-chained audit; SBOM and provenance; restore drill in CI.
- Patch tests: duplicate and interrupted-install tests.
