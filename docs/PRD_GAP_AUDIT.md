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
| ~~37 True file type~~ | Closed: `file: {true_type, disguised}` policy condition, evaluated on the endpoint and shown on events and incidents (see Closed below) |
| ~~38 Privacy~~ | Closed: four-eyes reveal, monitoring-scope exclusions, hash-only evidence, records of processing, evidence views audited (see Closed below) |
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
- ~~17 Approvals: two-person only. No multi-level, parallel, SLA, reminders or resubmission; no USB, driver or firmware approval types.~~ Closed: see below.
- ~~18 Automation: no scheduled or conditional workflow builder; 3 tiers instead of R0–R4.~~ Closed: see below.
- ~~19 Reports: compliance reports only. No executive or operational reports, no custom builder, no Excel export.~~ Closed: see below.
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
- **37 True file type (P0).** `extract.TrueType` names the type a file's bytes show from a closed vocabulary; `policy.FileSel` (`file: {true_type: [...], disguised: true|false}`) matches it and a name that claims another type. The agent types every file it reads, and the first 64 KB of a file it would otherwise skip when a policy asks; events carry `true_type` and `disguised` (migration 0440), the simulator replays them, and the console policy editor and the event and incident views show them. Commit ff364684.
- **38 Privacy (P0).**
  - Hash-only evidence level: `capture_evidence: hash` keeps per-detector counts and the content's SHA-256, no fragment of any value. Commit ad44f598.
  - Four-eyes reveal: request by one member, approval by a different one, time-boxed, audited on both acts; on by default with pseudonyms; owner-only switch (migration 0441). Commit a6caa8c2.
  - Monitoring-scope exclusions: folders, site patterns and weekly windows, in the signed bundle; the agent skips observation, not just upload (migration 0442). Commit 51684c6c.
  - Records of processing: `GET /api/v1/privacy/records-of-processing` (JSON, CSV) generated from the workspace's settings, and a console section. Commit a1d1db08.
  - Evidence views audited: match evidence, AI transcripts and retrieved files are each audited on success and refusal; no unaudited path was found, and a regression test now covers all three.
- **17 Approvals** (branch `worktree-agent-a417c8c0b116c404d`). A general approval workflow engine (`internal/server/approvalflow`, migration 0520). Request types: temporary access, DLP exception, USB access, sensitive data transfer, patch, driver, firmware, configuration change, administrative privilege, and automation action.
  - Policies per type have 1 to 5 sequential stages. Approvers in a stage act in parallel, either any K of them or all of them, and are named by role, SCIM group, department (new `users.department`, set by an admin or by SCIM's enterprise `department`) or person.
  - Each stage can have an SLA with reminders, and an escalation approver who may complete the stage alone once the SLA lapses. A sweep on console replicas runs this, notifying through `notify` (four new kinds).
  - Rejection needs a reason. Resubmission files a new version linked to the old one (`previous_id`, `root_id`). Full history is kept in `approval_flow_events`, which is append-only. Policy versions are kept too.
  - Emergency approval is owner-only, needs step-up and a reason of at least 20 characters, and is allowed only where the policy permits it. It is audited as `approval.emergency_override` and sent to every owner and admin.
  - Two-person changes (`changeapproval`) and endpoint requests (`api/approvals.go`) run through the engine inside their own handlers, which keep their own checks. Under the default policy (no row saved) both behave exactly as before: one approval by whoever they already admitted. Requests filed before 0520 keep the old rule.
  - Console: Settings › Approval policies (the stage editor) and Incidents › Approvals (the unified inbox, with stage progress, decide, emergency, withdraw and resubmit). A change or a device request links to its own page to be decided.
  - Left out:
    - Native requests for driver, firmware, patch, USB access and so on record the decision and fire the `approval_decided` workflow trigger, but do not themselves install anything or grant access; those actions stay in their own flows.
    - Endpoint requests cannot be resubmitted from the console (the device user files them again).
    - No console field for setting a member's department; it is set through the API or SCIM.
- **18 Automation** (branch `worktree-agent-a5382df61fa41a372`, 96c7eb3f..a8546cb3, merged here). Workflows start on a schedule or on an event.
  - Schedules use five-field cron in a named time zone. A slot in the spring-forward gap fires once after the gap, and a repeated fall-back wall time fires once.
  - Events: incident created or changed, device coverage gap, KEV patch missing, patch install failed, approval decided.
  - Conditions are typed (eq, neq, in, gte, lte, contains, exists; all-of or any-of). Actions come from an allow-listed catalogue whose typed parameters are checked at save: notify, create ticket, assign, tag, run an approved script, start a patch deployment, isolate a device, pause a rollout, collect diagnostics.
  - Every action has a PRD risk level R0–R4. Script tiers map onto it in `automation.ScriptTierRisk`: read-only R2, change R3, high R4.
  - Risk enforcement:
    - R0–R2 run.
    - R3 runs only under a pre-authorisation that someone other than the author recorded on the version (one action, bounded target count), or under an approval.
    - R4 runs only under an approval through the PRD 17 engine (request type `automation_action`). The approver can be neither the author nor whoever triggered the run, and the action must have a recovery plan saved on it.
  - Bulk safety: targets are bounded per action and per level; runs and per-target claims are idempotent through unique indexes; a stop rule ends a run on too many failures; every executor verifies its effect; a dry run previews targets and gates.
  - Versions are immutable (migration 0523). Runs keep per-step state, per-target outcomes and a log.
  - Console: Settings › Integrations › Workflows, with the builder (risk badges, dry run), run history and run detail.
  - Left out: on-device diagnostics (no agent command yet), and revoking a pre-authorisation other than by saving a new version.
- **19 Reports** (branch `worktree-agent-a8ae6a4d292adf412`, 03dbc047 and 07057431, merged here).
  - Six executive reports: posture, incident trends, patch compliance, vulnerability exposure, department risk by device group, remediation performance.
  - Ten operational reports: inventory, agent health, deployment status, install failures, missing updates, pending restarts, DLP violations, open incidents, approval backlog, SLA breaches.
  - Each report runs for a period and can be compared with the previous period of the same length, with deltas on the summary figures.
  - A custom report builder over an allow-listed dataset registry (`internal/server/reports`): columns, typed filters, grouping with aggregates, and a chart. Reports are saved as private, workspace-wide or for chosen roles (migration 0526).
  - Exports to CSV (formula-guarded), Excel (.xlsx, standard library, inline strings only) and PDF.
  - Saved reports are delivered on a schedule (0527) and shared by expiring, revocable, audited links (0529). This reuses the report-pack cadences, claim, deployment signature and link tokens. Produced files are kept and signed (0528).
  - Console: Reports › Reports.
  - Left out: department risk uses the device group, because the product records no department for devices.

