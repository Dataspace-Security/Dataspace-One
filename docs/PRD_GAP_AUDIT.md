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
| ~~37 True file type~~ | Closed: `file: {true_type, disguised}` policy condition, evaluated on the endpoint and shown on events and incidents (see Closed below) |
| ~~38 Privacy~~ | Closed: four-eyes reveal, monitoring-scope exclusions, hash-only evidence, records of processing, evidence views audited (see Closed below) |
| ~~6 Patch record~~ | ~~CVEs, reboot requirement and declared recovery method are not in the signed package record~~ Closed (c1ba691b): see Closed below |
| ~~33 Coverage~~ | ~~No active network discovery scan (passive ARP only); SCCM and DHCP only through CSV~~ Closed, see "Closed since the audit" |
| ~~34 Mass rollout~~ | ~~No PAC proxy support; no Ansible~~ Closed (7123aeb1, 75dd5ec7): see Closed below |
| ~~50 Event envelope~~ | ~~Missing correlation ID, severity, source component, OS, provenance~~ Closed: see below |
| ~~Rule 21 / Part L~~ | ~~CPU and RSS budgets not gated in CI; NFR constants differ from Part L~~ Closed, see below |
| ~~Rule 22~~ | ~~AV/EDR coexistence not tested automatically; no published exclusion lists~~ Closed, see "Closed since the audit" |
| ~~Rule 3~~ | ~~Offline buffer is 500 MB but has no 7-day guarantee; low-priority events can be dropped when full~~ Closed, see below |

### Closed

- **6 Patch record** (c1ba691b). Manifest schema 2 signs `cves`, `reboot` (none / may / always / unknown) and `recovery` {method, limitations} per package; schema 1 bundles still verify and show their recovery as "not declared". Acquisition fills them from MSRC (CVEs, RestartRequired), the Update Catalog (reboot behaviour), winget return codes and Linux package names; the build fills the rest from the kind. Stored by intake (migration 0460), returned by the API, shown in the approval queue and its confirmation (Rule 6), used to block rollbacks a bundle does not declare, to warn when a restart-needing package meets reboot policy "never", and in compliance for installed patches awaiting a pending restart. Left out: the agent does not yet report reboot needs per package, and non-Microsoft sources rarely state a reboot requirement (shown as unknown).
- **34 PAC proxy** (7123aeb1). `-proxy pac:<url>` or `wpad`, plus the Windows WinHTTP / AutoConfigURL and macOS `scutil` auto-config; pure-Go sandboxed PAC evaluator; fallbacks probed in order; DIRECT then the static proxy when the PAC is unavailable. Left out: DHCP-based WPAD (option 252) and per-user (HKCU) PAC settings.
- **34 Ansible** (75dd5ec7). `deploy/ansible` role and playbook install the .deb/.rpm and enrol idempotently from a vaulted variable; `deploy/ansible_test.go` validates the YAML, required variables and secret handling. Not run against a live fleet.

## P1 gaps

**DLP (Parts A, S)**
- ~~2.7 Cloud/SaaS DLP: **missing** (no Graph, Google Drive, Dropbox or Box connectors).~~ Closed (630520e9): see Closed since this audit.
- 1.1 Discovery: partly closed (630520e9). ~~No cloud or DB connectors; no ownership, exposure, or stale/duplicate data detection.~~ Still open: repository and email connectors, MySQL and SQL Server sampling (no driver in the build), access history, and endpoint rescans are still full rewalks (cloud connectors are incremental).
- 2.4 Print: observe-only on Windows; nothing on Linux or macOS; the watermark depends on the unbuilt driver.
- 2.9 and 37: screen capture, Bluetooth and messaging apps are Linux only. No RDP clipboard, FTP/SFTP or VDI controls. No print-to-PDF handling.
- ~~3.1 and 3.2 Policy: no conflict detection or scheduled activation. No time, business-hours, network, location, risk or device-compliance conditions.~~ (closed, see below)
- ~~1.4 Classification: no inheritance, propagation, review or approval, expiry or history.~~ (closed, see below)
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

## Closed since the audit

- **33 Coverage** (commit 0ca7cb64, migration 0480). Opt-in active network discovery from designated agents: the owner's `network_scan` capability plus a `network_scan.manage` designation, both carried only in the signed ops document; private subnets the device is on only, at most a /22 per subnet and 1024 addresses per run, ICMP echo plus a bare TCP connect to 22/135/445/548/3389/5985, rate-limited (max 50/s), then the ARP table; results as source `network_scan` ("Found on the network, no agent"), last scan per scanner in Coverage. DHCP lease import (ISC dhcpd.leases, Windows Export-DhcpServer XML, lease CSV) as source `dhcp`; SCCM administration-service connector (HTTPS, NTLM/Negotiate) as source `sccm`. Not yet run against a live network, Windows DHCP export or SCCM site: tested with a fake network and stand-in servers.
- **Rule 22 AV/EDR coexistence** (commit 123e6e5c, migration 0481). Published, versioned exclusion lists per OS (`docs/AV_EXCLUSIONS.md`, `docs/av-exclusions/*.json`, served under Add devices) in Defender, CrowdStrike, SentinelOne, Sophos, Trend Micro and Symantec shapes, kept equal to the installers by a test; a Windows CI job (`av-coexistence`) with Defender real-time protection on and no exclusion, plus the MSI install with Defender on (install-matrix); the agent reports AV/EDR products in its health and Defender's missing exclusions as the `av_exclusion_missing` coverage gap. Not covered: exclusions of products other than Defender cannot be read on the device (reported as unknown); no CI run with a third-party EDR; the CI job has not run yet (written without a Windows machine).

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

- **7.5 Windows** (959ac5eb, console ae4545f0). Windows Update for Business: the tenant sets quality and feature deferrals per fleet ring (Patches, Automation; migration 0510); each Windows device gets its ring's values in the signed ops document and writes the documented Windows Update policy values (DeferQualityUpdates / DeferFeatureUpdates and their periods), removing only what it wrote when turned off; it reports the values in force and whether DSS One, someone else or nobody set them (inventory kind `wufb`). WSUS beyond listing: Windows Update items now carry the WUA update id, and an administrator brings one in as a native package (`windows_update`); the agent installs it through the Windows Update Agent from the device's own WSUS or Microsoft Update, verifies it on a fresh WUA search and by KB in inventory, and never accepts licence terms. ConfigMgr: the agent reports the client (version, site) and the updates ConfigMgr has deployed to it; DSS One never installs a KB ConfigMgr deployed to that device, and with "leave OS patches to ConfigMgr" it skips cumulative updates, feature upgrades and Windows Update installs on devices with the client (targets not applicable with the reason; the device state carries `managed_by: configmgr`, not yet shown on the device page). Left out: WUfB target release version, pause and preview-build policies; ConfigMgr co-management workloads (Intune) are not read.
- **7.6 Linux** (959ac5eb). Repository-driven upgrades: "upgrade package X to version Y from the configured repositories" is a native package (`POST /api/v1/patch/native-packages`, or "Bring in" on the repository-updates panel) for apt, dnf, yum and zypper; the agent runs the manager non-interactively, upgrade-only, pinned to the version, and reports installed only when dpkg/rpm shows exactly that version (Rule 1). Snap and Flatpak: `snap refresh --revision` and `flatpak update --commit` to a pinned revision or commit, verified by the revision/commit read back (inventory now carries both). Live patch: Canonical Livepatch and kpatch state and the CVEs an applied live patch fixes are inventory; a missing kernel package whose CVEs are all live-patched counts as covered in compliance (listed in the device state as `livepatched`) while still shown as not installed; the console does not show live-patch state on the device page yet. Left out: apk and pacman native installs; snap/flatpak "available update" discovery (it needs the network), so their pins are typed in.
- **7.12 and 7.13 beyond Windows** (959ac5eb). Linux firmware through fwupd: devices and versions (`fwupd:<device id>` firmware items) and the releases fwupd's local metadata offers are inventory; an approved native `fwupd` package installs the pinned version (`fwupdmgr install <device> <version>`) only when the device is dual-image or the package declares vendor recovery, only on AC power with at least 30% charge (an unknown power state waits), and is installed when fwupd reports the version or pending a restart for a capsule. macOS firmware (system firmware, OS loader, SMC) is inventory only: Apple ships it with macOS updates. Linux drivers: loaded kernel modules (`kmod`) and DKMS modules with their kernel and state (`dkms`) are inventory. Left out: fwupd needs a version new enough for `install <device> <version>` (fwupd 1.9.x); the agent does not refresh LVFS metadata itself.
- **7.20 Configuration baselines** (959ac5eb, console ae4545f0). A fixed catalogue of checks per OS (`internal/baseline`) with a built-in Level 1 subset (Windows: firewall on for every profile, SMBv1 off, screen lock, minimum password length, BitLocker, Automatic Updates not disabled; Linux: SSH root login off, host firewall, pam_pwquality minlen, root on dm-crypt, automatic updates; macOS: application firewall, Gatekeeper, FileVault, automatic update checks, SSH root login). Baselines per OS or device group (migration 0511) reach devices in the signed ops document; the agent (`agent/osbaseline`) evaluates every 4 hours and reports; each change of result is kept as drift. Remediation runs only for an order an administrator with `baseline.manage` approved for named devices with a reason (audited), once, and is "applied" only when the rule passes when read again; the device records the previous value and a rollback order restores it. Console: Devices > Baselines with per-rule and per-device compliance, drift and approved changes. Configuration, never patches (Rule 12). Left out: no remediation for disk encryption (needs key escrow) or turning a Linux firewall on (can cut off remote access); no notification on drift yet; not a complete or certified CIS benchmark.
- **9.3 Risk ranking** (42dada8a). A documented 0-100 priority score per patch (`server/patch/priority.go`): known exploited 30, CVSS 25 (vendor severity stands in when none is imported), EPSS 20, the criticality of the most critical device missing it 15 (unset counts as medium), devices missing it 10 on a log scale. Known-exploited rows still lead by CISA due date, then the score orders the list. The console shows the score with its parts and sorts by it.
- **3.2 Policy context conditions** (branch `worktree-agent-ae078ff69988c8edb`). Six new condition leaves in `internal/policy/context.go`, each validated by the API, compiled into the signed bundle, evaluated on the agent and replayed by the simulator: `time` (the workspace's business hours and per-rule weekly windows, in device-local time), `network` (on or off the corporate network: corporate subnets, DNS search suffixes or a VPN interface, decided by the agent from its own interfaces, `agent/netctx`), `location` (the site and country of the matched corporate subnet, else the device record's site; no GPS), `risk` (user risk band at or above a level, from the server's incident risk scores, delivered per device in the signed ops document), `compliance` (disk encryption, agent health, OS patched within N days, delivered as flags) and `owner` (file owner from the OS on Windows, Linux and macOS, `agent/fileowner`; owning department as a directory group expanded at publish). Unknown facts satisfy no leaf, as `destination.encrypted` and `application.signed` do; `FailClosedPossible` treats every context leaf as reachable; the verdict cache keys on the facts and on a time epoch. Events carry the context they were decided in (`protocol.EventContext`, `events.policy_context`) so a replay agrees with the endpoint; events from older agents replay as unknown. Settings: `PUT /api/v1/settings/policy-context`, console Settings › Policy context. Migration 0490.
- **3.1 Conflict detection and scheduled activation** (same branch). `policy.Analyze` reports a rule that can never decide (another rule matches a superset of it and is stricter, or as strict and earlier; the comparison is syntactic and conservative) and two rules with the same scope and different verdicts. Returned as `warnings` from create and update, and from `GET /api/v1/policies/analysis`; shown in the editor (toast on save, notice on the review step) and as a tag on the Policies list. Never blocking. A policy carries `active_from`/`active_until` in its document, compiled into the bundle and honoured on the endpoint's decision clock, offline too, with the boundaries as verdict-cache deadlines; the console shows Scheduled, In its window or Schedule ended.
- **1.4 Classification lifecycle** (same branch). Classification rules by user, directory group (department) and process (`policy.ClassificationRule`, `/api/v1/classification/rules`), applied by the agent to files it sees written. Label inheritance: with it on, the agent gives a copy (same content hash, wherever it lands) the higher label of a labelled source it saw, and the event says so (`classification.source`, `inherited_from`). Every event's label feeds `file_labels` and an append-only `label_history` (late events cannot roll a label back). Lowering a label from the console needs a justification, and, when the workspace puts `label.downgrade` behind two-person approval, is held and replayed through the change-approval flow. Labels set by hand get a review date (per request or the workspace's review period); expired ones are flagged for reassessment and can be kept with a new date. Console: Settings › Classification (lifecycle settings, rules, labels due for review, label history by device and path or content hash). Migration 0491.
- **2.7 Cloud/SaaS DLP and 1.1 discovery connectors** (630520e9). `internal/server/connectors`: per-tenant connector records (migration 0500, `cloud_connectors` and `connector_actions`, RLS) with the credential sealed and write-only, scope, schedule, cursors, health and last error. A worker on every console replica leases each connector before syncing, takes due connectors in rounds with at most one per tenant, yields after 2,000 files and resumes from the provider's cursor, honours Retry-After (inline up to 15 s, otherwise backs off until then) and backs off 5 min to 6 h on failure. Microsoft 365 (OneDrive and SharePoint via Graph client credentials, delta queries including sharing changes) and Google Drive (service account with domain-wide delegation, first listing then the changes feed, resumable mid-listing) are complete; Dropbox Business (team members, list_folder cursor deltas) and Box (JWT app, PBES2 key decryption, folder walk then the admin event stream) list, read permissions and inspect; Postgres samples configured tables' columns read-only with a row cap. Content is read up to max_file_mb (Range requests through the SIEM SSRF guard), inspected with the detection engine and never stored; findings join `discovery_findings` with source = connector, owner from provider metadata, exposure (public / external / internal / private) and sharing, a SHA-256 for duplicates across places, and stale from modification time (per-connector days). Remediation -- remove public link, remove external sharing, apply a sensitivity label (Purview, Drive label, Box classification), notify owner -- only with the per-connector remediate switch on (default monitor-only), confirmed, recorded in `connector_actions` and the audit log; automatic actions are configurable per label and exposure. Console: Settings > Integrations > Cloud and database connectors, with the after-the-fact label (risk 12). Left out: MySQL and SQL Server (need a driver dependency), Dropbox team events, deletion of drives that leave the scope (their findings stay until the connector is removed), live-tenant verification (tests use fake providers).
