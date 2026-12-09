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
- 10.3 and 10.4: no holiday calendars or blackouts; no pre/post install scripts.
- 22: no failure classification, retry backoff, dead-letter queue or diagnostics bundle; no global or per-device emergency stop.
- 35: no Wake-on-LAN or nearest-source selection.
- 41 Disk encryption: status only. No key escrow, no enforcement, not an input to DLP.
- 42: no self-service app catalogue; no required-vs-available.
- 43: no restart prompt on macOS or Linux; no call detection.
- 44: no vendor or product rules; no Patch Tuesday trigger.

**Platform (Parts C, D, R, U)**
- 11, 15: ~~no dynamic device groups~~ (closed, see below). No business units, departments or locations as structure (dynamic groups read department and location from directory or CMDB imports where present). No quotas.
- ~~12 App control: Linux only and block-list only. No publisher trust, no allow-list mode, no local admin monitoring.~~ (closed, see below; Windows and macOS enforce after launch, not before)
- 13, 14 Servers and K8s: ~~no dependency mapping, cluster-aware rolling, LB coordination~~ (closed, see below); no image vulnerabilities or SBOM; K8s untouched.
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

- **12 App control** (commits b38fc99a, e5d88e6e; migration 0570). Rules match SHA-256, path, name, and now publisher: the Windows Authenticode signer (verified, by subject or certificate thumbprint), the macOS code-signing team id or Developer ID name, the Linux owning package and its vendor or maintainer. Rules block or allow; the list is a block list or an allow list (the operating system's own root-owned programs, and AppLocker's default folders on Windows, always run; an enforce-mode allow list with no allow rule goes out in audit). Modes learning (records every program, blocks nothing; console "Learning results" turns them into allow rules by publisher or file), audit and enforce. Local administrators on all three systems (Administrators by SID, admin, sudo/wheel/admin) with every addition and removal recorded; privileged launches (sudo, su, doas, pkexec, run0; elevated Windows processes of a person); portable launches (Downloads, temporary folders, removable media); unauthorized software against the software catalogue's approved and blocked lists; temporary authorization of a blocked program on one device for 1 h, 1 d or 1 w through the exception grants. Console: Settings, App control (rules, learning, administrators, privileged and portable launches, enforcement by device, unauthorized software); mode, list kind and Windows policy under Security controls.
  What blocks and what only monitors (Rule 10; there is no `docs/SUPPORT_MATRIX.md` on this branch):

  | | Linux | Windows | macOS |
  |---|---|---|---|
  | Stops a disallowed program before it runs | Yes (fanotify exec gate) | Only through the generated AppLocker (Enterprise/Education/Server, Application Identity service running) or WDAC (block lists; path rules) policy, audit first | No |
  | Terminates it just after it starts (about 1 s) | Only where fanotify is unavailable | Yes (launch monitor) | Yes (eslogger when the agent may run it, else 1 s sampling) |
  | Publisher rules | Owning package (dpkg/rpm), vendor or maintainer | Authenticode signer, thumbprint | Team id, Developer ID name |
  | Local admins, privileged and portable launches, learning | Yes | Yes | Yes |

  Not done: no pre-execution block on Windows or macOS from the agent itself (its kernel components are unsigned); AppLocker and WDAC hash, name and thumbprint rules are not generated (their hashes are Authenticode hashes) and are left to the monitor, listed per device as "not in the Windows policy"; WDAC allow lists are not generated; Linux "package origin" is the package database's record, not the repository it came from; administrators granted by a directory group in sudoers are not expanded. Not run on a real Windows or macOS machine: the AppLocker/WDAC apply path, the Authenticode and codesign lookups, Toolhelp process listing and eslogger are tested through their parsers and generators only.
- **11 Dynamic device groups** (commit 8d59ee77; migration 0571). A group is static or dynamic; a dynamic group's rule (all/any of up to 20 conditions on OS, OS version, hostname, agent version and mode, tag, site, department and location from directory or CMDB imports, criticality, ring, hardware maker, model, memory and cores, installed software, health and coverage gaps, days since last seen) places devices, re-evaluated when the rule changes, when a device's tag changes or it reports its software, and every ten minutes. Membership is the existing `devices.device_group_id`, so dynamic groups scope policy bundles, enrollment, maintenance windows, FIM watches, patch rings (group names kept in step) and reports exactly as static ones do. One group per device: a device placed in a static group by hand stays there; the rest join the first matching dynamic group by priority. Console: Settings, Device groups, with a rule builder and a live count (matching, pinned, sample). Not done: a device in two groups at once; business units as tenant structure (only imported department/location).
- **13 Servers** (commit e943b308; migration 0572). Server inventory (devices tagged server, clusters, listening ports); declared dependencies and observed ones (a server's outbound connections to an address and port another device listens on, from the host report, servers only); clusters with member order, a minimum kept in service, health checks and drain/undrain hooks (library scripts below the high tier, run on the member, e.g. calling HAProxy's runtime API, an NGINX upstream API or an F5 pool member); rolling runs that patch one member at a time through one approved deployment (an empty gate ring, then one ring per member in dependency order, so a server restarts before those that need it), waiting for the minimum healthy, draining, installing, checking, returning to service, and pausing on any failure. Health checks gain `process_running`, `http_ok` (local URL) and `db_connect` (Postgres, MySQL, Redis, no credentials). Console: Settings, Servers (inventory, clusters, dependencies, rolling-run progress per member). Not done: no built-in HAProxy/NGINX/F5 client (the hook scripts do it); no SQL Server or Oracle probe; reboot ordering is per rolling run, not across unrelated servers; not run against a live cluster.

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

