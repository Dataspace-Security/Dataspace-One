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
- ~~10.3 and 10.4: no holiday calendars or blackouts; no pre/post install scripts.~~ Closed, see "Closed since the audit"
- ~~22: no failure classification, retry backoff, dead-letter queue or diagnostics bundle; no global or per-device emergency stop.~~ Closed, see "Closed since the audit"
- ~~35: no Wake-on-LAN or nearest-source selection.~~ Closed, see "Closed since the audit"
- ~~41 Disk encryption: status only. No key escrow, no enforcement, not an input to DLP.~~ Closed except the DLP condition itself, see "Closed since the audit"
- ~~42: no self-service app catalogue; no required-vs-available.~~ Closed except an end-user surface on the device, see "Closed since the audit"
- ~~43: no restart prompt on macOS or Linux; no call detection.~~ Closed, see "Closed since the audit"
- ~~44: no vendor or product rules; no Patch Tuesday trigger.~~ Closed, see "Closed since the audit"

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

## Closed since the audit

- **33 Coverage** (commit 0ca7cb64, migration 0480). Opt-in active network discovery from designated agents: the owner's `network_scan` capability plus a `network_scan.manage` designation, both carried only in the signed ops document; private subnets the device is on only, at most a /22 per subnet and 1024 addresses per run, ICMP echo plus a bare TCP connect to 22/135/445/548/3389/5985, rate-limited (max 50/s), then the ARP table; results as source `network_scan` ("Found on the network, no agent"), last scan per scanner in Coverage. DHCP lease import (ISC dhcpd.leases, Windows Export-DhcpServer XML, lease CSV) as source `dhcp`; SCCM administration-service connector (HTTPS, NTLM/Negotiate) as source `sccm`. Not yet run against a live network, Windows DHCP export or SCCM site: tested with a fake network and stand-in servers.
- **Rule 22 AV/EDR coexistence** (commit 123e6e5c, migration 0481). Published, versioned exclusion lists per OS (`docs/AV_EXCLUSIONS.md`, `docs/av-exclusions/*.json`, served under Add devices) in Defender, CrowdStrike, SentinelOne, Sophos, Trend Micro and Symantec shapes, kept equal to the installers by a test; a Windows CI job (`av-coexistence`) with Defender real-time protection on and no exclusion, plus the MSI install with Defender on (install-matrix); the agent reports AV/EDR products in its health and Defender's missing exclusions as the `av_exclusion_missing` coverage gap. Not covered: exclusions of products other than Defender cannot be read on the device (reported as unknown); no CI run with a third-party EDR; the CI job has not run yet (written without a Windows machine).

- **Patch P1: 10.3, 10.4, 22, 35, 41, 42, 43, 44** (commits df10e66e, 7cbec85a, 66da010f, 36972318; migrations 0560-0564). Console: Patches > Safety & software, and the auto-approve rule form.
  - 10.3 Blackouts and holiday calendars (`server/patch/blackouts.go`): per workspace or device group, in their own time zone, one-off, yearly (holidays, grouped by calendar) or weekly; the dispatcher and the live install check every agent makes refuse inside one, so a package staged earlier waits too; an emergency deployment waits unless the blackout allows it.
  - 10.4 Pre/post-install scripts from the script library: single scripts of the read_only or change tier, version pinned when the deployment is created, carried in the signed patch ticket, run through the agent's script runner with the script's (or the deployment's) timeout; the outcome (exit code, timeout, output tail) is kept on the target; a failing pre-script stops that device's install. Creating such a deployment needs `script.run` and the script switch.
  - 22 Failure handling (`internal/patch/failclass`, `server/patch/failures.go`): every failure is classified (network, disk, dependency, signature, exit code, installer busy, user cancelled, restart blocking, not applicable, pre-script, health check, policy, interrupted); retryable ones back off per task (15 min doubling to 24 h), the rest and those out of retries are dead-lettered into a queue to retry or abandon; diagnostics bundles (agent records, CBS/DISM/WU/MSI, dpkg/apt/dnf/yum, install.log, disk and power) sealed to a one-request key, opened with `patch.diagnostics.read` and a reason, audited; emergency stop per device (new) and platform-wide (the operator's `patcher/install` kill switch) beside the workspace halt.
  - 35 Wake-on-LAN through an awake device on the same IPv4 network, for the target's own reported addresses only, directed broadcast of the waker's own network only; nearest source measured on each device (64 KB timed read of relays, peers, mirror, vendor), remembered per site on the device and on the server, passed as a hint in the grant. The grant stays vendor-first.
  - 41 Disk encryption: BitLocker status, protector ids and recovery passwords (Get-BitLockerVolume), FileVault status and whether a personal key exists, LUKS header version and key slots; secrets sealed by the device to a one-request key and kept sealed under the KEK; reading needs the new `encryption.recovery_key.read` (owner by default) and a reason, audited; a "require encryption" policy gives unencrypted devices a gap; on Windows an administrator may ask to turn BitLocker on, a second approves, the new recovery password is escrowed first and the enable step refuses without it. `DeviceEncryptionCompliant` is the flag source for a DLP device-compliance condition.
  - 42 Self-service catalogue: publish approved packages as apps, assign them to groups as required (a deployment through the group, waiting for the usual approval) or available (people ask from their device through the agent API; with or without an administrator's approval); blocklisted software is uninstalled through the existing block, linked from the catalogue; package dependencies hold an install until its dependencies are installed on that device (cycles refused).
  - 43 Restart prompts on macOS (osascript dialog in the console user's session, countdown via "giving up after") and Linux (zenity, kdialog, notify-send, else logged and deferred), and a desktop notice before the forced restart; no restart prompt or forced restart during a call or presentation (Windows QUNS, macOS display-sleep assertions of conferencing apps, Linux logind idle inhibitors), held at most 4 h without using a deferral.
  - 44 Auto-approve rules narrowed by vendor, product and version range; a Patch Tuesday trigger (second Tuesday plus offset days, in a chosen time zone); a known-exploited fast track (no wait, emergency speed, its own ring limit); holds per vendor, product or version that stop every rule. All recorded under the rule (`rule:<name>`) in approvals and audit.
  - Not done: the DLP `compliance` policy condition does not exist on this branch, so the encryption flag is exposed (`DeviceEncryptionCompliant`) but not yet read by a policy; there is no end-user app on the device for the catalogue (the agent API `GET /api/agent/v1/patch/catalogue`, `POST .../request` is ready for the portal or tray); FileVault keys are not escrowed (the agent cannot read them; MDM escrow is the path); the Windows call check runs in the service's session, so it sees presentation mode and full-screen apps only where the agent runs in the interactive session until the session helper relays it. None of it has been run on a real Windows or macOS machine, a real network for Wake-on-LAN, or a BitLocker volume: tested with fakes and a database.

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

