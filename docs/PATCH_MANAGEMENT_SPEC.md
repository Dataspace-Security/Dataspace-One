# Patch management: product and engineering spec

Status: proposal, 2026-11-21. Nothing here is built unless the "Today" column
says so. Companion to [features/08](features/08-vulnerability-patch-management.md),
[ADR-0010](adr/0010-patch-domain-on-postgres-rls.md) and
[ADR-0015](adr/0015-patch-distribution-and-two-phase-install.md).

## 1. The problem in one paragraph

DSS ONE can already *deliver* a patch well: approval (with two-person sign-off),
rollout in rings that pause on failures, maintenance windows, signed per-device
download tickets, a two-phase install, reboot rules and rollback. What it cannot
do is the half a customer buys a patch product for: **know which updates exist,
know which machines need them, and keep machines patched without someone
hand-building every package.** Today an operator writes a `spec.json`, signs it
with `dssonectl` and uploads it; "missing" is an exact name match against what
was uploaded; the plane is switched off in production; and no install has ever
run on a real Windows machine.

The Offline Patcher (`Dss-Offline-Patcher`, "offpatch") solved most of the
discovery half for air-gapped banks. This spec takes what it got right, drops
what only exists because of the air gap, and designs the connected SaaS version
the way commercial products (NinjaOne, Automox, ManageEngine Patch Manager Plus,
Ivanti) do it.

## 2. Goals and non-goals

**Goals**

1. A tenant installs the agent and, with no further setup, sees within one day:
   every missing OS update and third-party app update per device, with severity,
   CVEs where known, and a compliance percentage.
2. A tenant can make patching automatic: "security updates to the pilot group on
   Tuesday night, everyone else three days later if fewer than 5% failed,
   reboot within 48 hours with up to three deferrals".
3. Third-party apps (browsers, Zoom, Adobe Reader, Java, 7-Zip, Notepad++, VS
   Code, ...) are patched from a catalogue we maintain. No customer packages
   anything for the common 150 apps.
4. Evidence an auditor accepts: per-device patch history, "compliant as of
   <inventory time>", exceptions with an owner and an expiry, signed exports.
5. Every claim of "installed" is proven by a later inventory, never by the
   agent's say-so alone.

**Non-goals (for this spec)**

- Air-gapped operation. That stays the Offline Patcher's job (section 12).
- Driver, firmware and BIOS updates.
- Windows feature upgrades (22H2 → 24H2) and macOS major upgrades. Scan and
  report them; do not orchestrate them yet.
- Building packages for arbitrary in-house software. Custom packages keep working
  through the existing signed-bundle upload, which gets a console upload screen.

## 3. How a real patch product is shaped

| Concern | How commercial products do it | What we do |
| --- | --- | --- |
| OS updates | Ask the OS's own updater what is missing and tell it to install. No vendor files are hosted. | Same: Windows Update Agent, `softwareupdate`, apt/dnf/zypper (section 6). |
| Third-party apps | A vendor-maintained catalogue: detection rule + download URL + hash + silent switches per app version. | A platform catalogue built by a scheduled acquisition job from winget + vendor feeds (section 7). |
| Download | Endpoint downloads from the vendor CDN, verifies hash and signer; optional mirror. | Same, with our object store as fallback (7.4). |
| Policy | "Patch policies": scope + content filter + schedule + reboot rules + auto-approval. | A `patch_policies` object that generates deployments (section 8). |
| Vulnerabilities | Severity from the vendor, CVEs and KEV flags, "exploited in the wild" first. | MSRC, distro advisories, CISA KEV; NVD later (section 9). |
| End user | Notification, snooze reboot, deadline. | Session helper with deferrals (section 10). |
| Reporting | Compliance %, missing by severity, SLA ageing, per-device history. | Section 11. |

## 4. What we keep from the Offline Patcher, and what we do not

**Keep (principles and code)**

- *Silence is never compliance.* A device whose inventory is older than the
  freshness window is "unknown", never "compliant".
- *Only the server marks an install verified*, from a fresh inventory line that
  it keeps as evidence.
- The target state machine: `deferred`, `busy` (installer in use: does not spend
  a retry), `lost_after_install` (went silent after installing).
- Two-person approval, including the check that one admin did not create both
  approving accounts.
- Content-addressed immutable storage; signed manifests re-verified on the
  endpoint; replay sequences; **signer pinning** (first vendor signer seen for a
  package is pinned, later versions must match); revocation checks.
- The acquisition code: winget manifest parsing, vendor version feeds,
  Authenticode and `.pkg` (xar) verification, known silent switches, resumable
  downloads with a stall watchdog. In this repo it lives as
  `internal/patch/acquire` and `internal/patch/intel` on the default build,
  and depends on `manifest` and `safezip`. The winget index reader still
  opens the community SQLite index read-only; that is not the retired server.
- Exceptions with an owner, compensating controls and an expiry.
- Signed auditor evidence export and a hash-chained audit trail.

**Do not keep**

- Scraping the Microsoft Update Catalog. In a connected product the endpoint asks
  Windows Update; we never host Microsoft's files.
- `.pmb` bundles as the *only* way content arrives, the transfer adapters and
  acquisition requests. They exist because of the air gap. Signed bundles stay as
  the path for custom packages.
- SQLite, a single connection, and the legacy `internal/patch/store`. Everything
  lives in Postgres under RLS (ADR-0010). The legacy compliance code depends on
  that store, so it is rewritten, not revived.

## 5. Where we are today (verified 2026-11-21)

| Area | Today |
| --- | --- |
| Patch plane in production | Off. Needs an object store or `-patch-repo-dir`, plus a sealer (`cmd/dssone-server/main.go` ~580). Production has no object store yet (S3 pending). |
| Tenant access | `patchConfigured` (internal/server/api/patch.go:43) returns 403 without the Patcher product. On-prem, `licensing.GrantFor` returns false for anything but DLP because only `dslic1` is parsed; `license.ParseV2` exists and is never called. |
| Inventory | Patch engine reports registry + `Win32_QuickFixEngineering` on Windows, dpkg/rpm on Linux, into `patch_endpoints.inventory` (JSON). The separate DLP software list (`device_software`) is Windows-only. |
| "Needed" | `internal/server/patch/needed.go`: approved catalogue packages checked against inventory by exact identity, KB supersession honoured. No feed, no version comparison. |
| Content | Manual: `dssonectl patch build/send`. No console upload. |
| Delivery | Built: approvals, rings, windows (UTC), deadlines, concurrency, bandwidth caps, signed tickets, two-phase install, download before approval (signed download-only prestage tickets, payload kept on the endpoint), reboot policy, rollback. |
| Sweeps | `SweepDeployments` and `SweepUnverified` (internal/server/patch/sweep.go) are never called. |
| Paid features | `staged_rollout`, `auto_approve`, `compliance_reporting` are only billing labels; only `multi_os` is enforced on the agent. |
| Real-machine proof | None for Windows install. A real agent has enrolled and received patch keys. |

### 5.1 Built in roadmap phase 7 ("patching live", migration 0112)

| Area | Now |
| --- | --- |
| Compliance | One computation (`internal/server/patch/compliance.go`) behind `GET /patch/compliance`, the Patches page header, the needed report and the Home card: compliant = inventory under 3 days old and no missing approved patch; no inventory, stale inventory or no patch state at all = unknown, counted against. An active compensating control stands in for a patch; an overdue one does not. |
| Console | One Patches page (`/patches/needed`): compliance header, one list filtered by status, severity, classification and device group, row actions approve / deploy / defer / expedite / CVEs; deployments, approvals, compensating controls, automation and the catalogue below. `/patches/catalog`, `/approve`, `/deploy` redirect into filters. The device drawer shows patch state and the pending restart. |
| KEV | The CISA KEV JSON is imported per tenant (`POST /patch/kev`, or an API key with `patch:intake`); packages carry CVEs (operator-set, or named in the title); KEV fixes rank first and can be expedited (every fleet ring now, behind change approval `patch.expedite` when the tenant chooses). Automatic KB to CVE mapping (MSRC) is not built: an operator records the CVEs. |
| Rules | Auto-approve rules: classification, severity, KEV-only, delay, outermost fleet ring, speed. A rule is one approver. Run by the automation loop with the promoter and the two sweeps (now called). |
| Rings | Ring mode `fleet` uses `devices.rollout_ring` (pilot .. general) as group tokens `ring:<name>`; promotion gated by soak and success rate, the tenant promotion window and freeze, and rollout's speeds; auto-pause on failures; pull-back cancels not-started installs in outer rings. |
| Reboots | Tenant reboot policy (never / window / deferrable N times or N hours, then forced with a countdown) on the sync response; agent decision in `internal/agent/patch/reboot.go`; Windows asks through the existing WTS message box; macOS and Linux have no prompt and restart at the limit. |
| Not done | Edition gates (`auto_approve`, `staged_rollout`) are still not enforced (the plan check is DLP-plan based). Deployment windows are still UTC. Notifications reuse `rollout.halted`. The compliance packs have no patch control, so the register shows only on the Patches page. Turning the patch plane on in production is unchanged (section 13, phase 1). |

## 6. OS updates through the native updater

The agent asks the operating system, reports what is missing as inventory, and
installs through the same updater when a deployment says so. The two-phase
install, tickets and state machine stay; only the "installer" changes from "run
this file" to "ask the updater to install these update IDs".

### 6.1 Windows

- **Scan**: Windows Update Agent COM API (`Microsoft.Update.Session` →
  `IUpdateSearcher.Search("IsInstalled=0 and IsHidden=0")`), as LocalSystem, once
  a day and on demand. Report per update: `UpdateID`, `RevisionNumber`, KB,
  title, MSRC severity, classification (Security / Critical / Definition /
  Feature / Driver), `SupersededUpdateIDs`, size, `RebootBehavior`, and whether it
  is already downloaded.
- **Source awareness**: report where Windows Update is pointed (Microsoft Update,
  a WSUS server, Windows Update for Business policies via
  `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`). A device managed by
  WSUS or WUfB is shown as "managed elsewhere": we scan and report but refuse to
  install unless the tenant opts in, so we never fight Intune or a WSUS admin.
- **Install**: `IUpdateDownloader` + `IUpdateInstaller` for the approved update
  IDs only, inside the window, with our reboot handling (section 10). Exit is the
  WUA `ResultCode` and `HResult`, mapped through the existing exit-code table and
  CBS log parsing (`internal/agent/patch/cbslog.go`).
- **Offline fallback**: when WUA cannot reach Microsoft (proxy rules), the
  existing MSU path stays as a manual fallback.

### 6.2 macOS

- **Scan**: `softwareupdate --list --all` plus `system_profiler SPInstallHistoryDataType`.
  Report label, version, recommended, restart required, and security response
  (Rapid Security Response) flags.
- **Install**: honest limit: on Apple silicon, installing macOS updates without a
  user present needs an MDM with a bootstrap token. Without MDM we install what
  `softwareupdate --install <label>` can install unattended (Safari, XProtect,
  command line tools, some security responses) and *notify the user* for the
  rest, with a deadline and a link to System Settings. With an MDM present, show
  "managed by MDM" like WSUS on Windows.

### 6.3 Linux

- **Scan**: `apt-get -s upgrade` + Ubuntu/Debian security pocket detection;
  `dnf updateinfo list --security` / `yum updateinfo` (gives advisory IDs, CVEs
  and severity directly); `zypper list-patches --category security`.
- **Install**: the package manager, restricted to the approved advisories or
  package versions (`dnf upgrade --advisory=...`, `apt-get install pkg=ver`).
  Replaces today's "never call apt or dnf" rule, which made sense only for
  operator-supplied `.deb`/`.rpm` files; that path stays for custom packages.
- **Reboot**: `needs-restarting -r` / `/var/run/reboot-required`.

### 6.4 Data the server keeps

New table `patch_os_updates` (platform-wide, not per tenant): one row per update
identity (`os`, `source`, `update_id`, `revision`), title, KB/advisory, severity,
classification, CVEs, supersedes, first_seen. Agents' scan results reference these
rows; per-device state goes in `patch_device_findings` (section 9.2).

## 7. Third-party app catalogue

### 7.1 Shape

A **platform catalogue** we run once for all tenants, not something each tenant
builds. One row per app (`7zip.7zip`) and per version, each version carrying:

- detection: how to tell it is installed and which version (ARP DisplayName
  pattern, Publisher, ProductCode / UpgradeCode, bundle id on macOS, package name
  on Linux), from winget's `AppsAndFeaturesEntries` plus curated overrides;
- installer per architecture and scope (machine / user): vendor URL, SHA-256,
  size, installer type, silent and upgrade switches, expected signer;
- vendor severity and CVEs when the vendor publishes them;
- status: `discovered → verified → published → withdrawn`.

### 7.2 Acquisition job

A scheduled job in the server's background loop, under a Postgres advisory lock
so exactly one replica runs it (the way the patch dispatcher already runs),
every 4 hours:

1. Pull winget manifests for the curated list (start: 150 apps covering most
   enterprise fleets) and the vendor feeds the Offline Patcher already supports.
2. For each new version: download once, verify SHA-256 against the manifest,
   verify the Authenticode / pkg signer, check revocation, enforce the **signer
   pin** (same CN/O as previous versions; a change holds the version for a human).
3. Optional malware scan (ClamAV sidecar).
4. Store in the object store content-addressed under `platform/patch/<sha256>`
   (shared by all tenants; one copy per binary), write the catalogue row, sign
   the catalogue entry with a platform catalogue key whose public half ships in
   every agent, like the bundle signing key.
5. Mark `published` after a 24-hour soak during which our own canary devices
   install it (section 13). Emergency override for KEV-listed fixes.

This revives `internal/patch/acquire` and `internal/patch/intel` (remove the
legacy tag, replace their store calls with Postgres), so the work is integration,
not new parsing code.

### 7.3 Tenant side

Tenants do not approve the catalogue; they choose **which apps** to manage and
**how** (policy, section 8). Default: every catalogue app found on their devices
is reported; installing needs a policy. A tenant can block an app version
("known to break our ERP") which removes it from their deployments.

### 7.4 Download path

The signed ticket gains a `sources` list: the vendor URL first, our object store
second. The agent tries them in order and accepts only bytes whose SHA-256 and
signer match the ticket. Vendor first keeps our egress near zero; the mirror
covers vendors that rotate URLs or block regions.

### 7.5 Custom packages

The existing signed-bundle upload stays for in-house software, with a console
upload screen (drag a bundle, see the intake checks pass or fail).

## 8. Patch policies (automation)

A policy is what customers actually configure; deployments become what a policy
produces, plus one-off manual ones.

`patch_policies`:

| Field | Meaning |
| --- | --- |
| `name`, `enabled` | |
| `scope` | device groups (and exclusions) |
| `content` | OS: classifications (security, critical, definitions, other) and minimum severity; apps: all managed / listed apps; excluded KBs / app versions |
| `rings` | ordered groups with `delay_days` and `max_failure_pct` to advance |
| `approval` | `auto` (approved when it appears), `auto_after_days`, `manual`, `two_person` |
| `schedule` | days of week + window start/end **in the tenant's time zone** (today windows are UTC), or "as soon as possible" |
| `reboot` | `never` / `in_window` / `user_deferrable` with `max_deferrals` and `deadline_hours` |
| `notify_user` | whether and how far ahead the user is told |

A policy evaluator (same advisory-lock loop) runs every 15 minutes: for each
policy, compute the approved set from findings, create or extend the deployment
for the current ring, and advance rings whose delay passed and failure rate is
under the limit. This is where `SweepDeployments` and `SweepUnverified` finally
get called. Server-side deadline fallback (deferred in stage 4) lands here.

Editions: `auto_approve` gates `approval=auto*`; `staged_rollout` gates more than
one ring; both enforced in the API, not only billed.

## 9. Vulnerabilities and compliance

### 9.1 Sources

| Source | Gives | Phase |
| --- | --- | --- |
| MSRC CVRF API (already parsed by `acquire/msrc.go`) | KB ↔ CVE, severity, exploited flag | 5 |
| dnf/yum/zypper advisories, Ubuntu USN, Debian DSA | advisory ↔ CVE, severity | 5 |
| CISA KEV catalogue (daily JSON) | "known exploited" flag + due dates | 5 |
| Vendor advisories for catalogue apps (Mozilla, Google, Adobe, Oracle CPU) | app version ↔ CVE | 5 |
| NVD CPE matching | everything else | later; noisy, needs curation |

### 9.2 Data model

- `vuln_cves`: id, CVSS, EPSS (optional), KEV flag and due date, published.
- `patch_fix_cves`: which update / app version fixes which CVE.
- `patch_device_findings` (per tenant, RLS): device, item (OS update id or app
  version), state (`missing`, `installed_verified`, `pending_reboot`, `failed`,
  `excepted`, `not_applicable`), first_seen_missing, last_evidence_at,
  evidence (the inventory line), and the deployment/target that fixed it.
- `patch_exceptions`: scope (device, group or tenant-wide, which the Offline
  Patcher lacks), item, owner, reason, compensating control, expires_at.
- `patch_history`: append-only per device and item, the audit trail of state
  changes.

### 9.3 Compliance rules

- A device is **compliant for a policy** when it has no `missing` finding of the
  policy's content older than the SLA for its severity (default: KEV 7 days,
  critical 14, important 30, moderate 60, low 90; tenant-editable), **and** its
  last inventory is within the freshness window (default 3 days).
- Stale inventory → `unknown`, counted against compliance, never for it.
- `installed_verified` only when a later inventory shows the update or version.
  An agent's "installed" with no inventory proof within 24 hours becomes
  `failed: unverified` (what `SweepUnverified` already does, once called).

## 10. End-user experience

The agent runs as a service in session 0 and cannot draw a window. A small
session helper (`dssone-agentw.exe` on Windows, the windowless build the per-user
install already ships; a LaunchAgent on macOS; a `notify-send`/D-Bus helper on
Linux) runs in each user session, talks to the agent over the local socket and
shows:

- "Updates will install tonight between 22:00 and 02:00" (from `notify_user`);
- "Restart needed to finish security updates": **Restart now / In 1 hour /
  Tonight**, deferrals counted against `max_deferrals`, then a final 10-minute
  countdown at the deadline (today: a 10-minute `shutdown.exe` warning with no
  choice);
- "Close Chrome to update it" with the existing app-quiesce logic.

Every prompt and choice is reported (audit: who deferred what, when).

## 11. Console

| Page | What it shows |
| --- | --- |
| Patch overview | Compliance % by policy and OS; missing by severity; KEV items outstanding with days left; devices not reporting; failing installs. |
| Updates | Every known missing item across the fleet: severity, CVEs, KEV, devices affected, oldest missing, approve / exclude. Replaces "Needed". |
| Apps | Catalogue apps found in the tenant, versions in the fleet, latest version, managed or not. |
| Policies | Create and edit policies (section 8), with a preview of "what this would install on which devices now". |
| Deployments | Existing page, plus the policy that created each one. |
| Device → Patches tab | Per-device history, pending reboot, findings, exceptions. Missing in both products today. |
| Exceptions | List, expiry warnings. |
| Reports | Compliance report (PDF + CSV), signed evidence ZIP, SLA ageing. |
| Packages | Custom bundle upload with intake results. |

## 12. Relationship with the Offline Patcher

They stay two products: the Offline Patcher for air-gapped customers (it runs a
single SQLite server inside the customer's network), DSS ONE Patch for connected
fleets. For now code is copied and adapted, because the two stores differ
(SQLite there, Postgres with RLS here). A later step can extract the parts that
touch no store (manifest format, acquire, intel, signer pinning, verification)
into one Go module both import.
Improvements made here that the bank also needs (tenant-time-zone windows,
group-wide exceptions, reboot deferral) are worth backporting.

## 13. Rollout plan

Each phase ends with a demonstrable result on real machines, not only tests.

**Phase 1: switch it on and prove one install (1 week)**
- Configure the object store on production (or `DLP_PATCH_REPO_DIR` on a volume
  as a stop-gap), restart, confirm `patch_enabled=true`.
- Grant the Patcher product to the QA Operator Demo workspace.
- Fix `GrantFor` to read `dslic2` (ParseV2) for the Patcher on-prem.
- Call `SweepDeployments` / `SweepUnverified` from the server loop.
- **Acceptance**: a Windows test machine (a real VM, plus a `windows-latest` CI
  job that runs server + agent end to end) receives a 7-Zip MSI through
  approve → deploy → ticket → download → install → inventory → `verified`, and a
  rollback removes it.

**Phase 2: OS updates via native updaters (3 weeks)**
- WUA scan and install on Windows; `softwareupdate` scan (+ limited install) on
  macOS; apt/dnf/zypper on Linux; "managed elsewhere" detection.
- `patch_os_updates`, `patch_device_findings`; Updates page.
- **Acceptance**: a fresh Windows 11 VM shows its missing cumulative update with
  severity within an hour of enrolment, and installs it in a window with a
  verified result after reboot.

**Phase 3: third-party catalogue (3 weeks)**
- Revive `acquire`/`intel`; acquisition job; platform catalogue key; signer
  pinning; vendor-first download; Apps page; 50 apps first, then 150.
- **Acceptance**: an old Chrome and an old 7-Zip on the test VM are detected as
  outdated and updated by a manual deployment with no operator packaging.

**Phase 4: policies and automation (2 weeks)**
- `patch_policies`, evaluator loop, rings with delays, tenant-time-zone windows,
  edition gates enforced.
- **Acceptance**: a policy patches the pilot group on its own on a schedule and
  advances to the second group after the delay.

**Phase 5: vulnerabilities and compliance (3 weeks)**
- MSRC, distro advisories, KEV, vendor advisories; findings + SLA rules;
  exceptions; overview, device tab, compliance report, evidence export.
- **Acceptance**: the overview shows "3 KEV items outstanding, oldest 4 days";
  an exception removes one with an expiry; the PDF report matches the screen.

**Phase 6: end-user experience (2 weeks)**
- Session helper, deferrals, notifications on all three OSes.
- **Acceptance**: a user defers a reboot twice and is restarted at the deadline
  after a countdown; every choice is in the audit log.

Canary fleet: from phase 2 on, a small set of our own VMs (Windows 10, 11,
Server 2022, Ubuntu LTS, RHEL-compatible, macOS) enrolled in an internal tenant
receives every catalogue version first.

## 14. Security notes

- The platform catalogue key is the most sensitive key we add: it can make every
  agent install a binary. Keep it in KMS / an HSM, sign in the worker only, log
  every signature, and keep agents verifying the vendor signer pin as a second,
  independent check.
- Tickets stay per device and short-lived; the vendor URL in a ticket is a hint,
  the hash is the authority.
- WUA and package-manager installs run only update IDs the server approved; the
  agent never runs "install everything".
- Tenants never upload into the platform catalogue; custom bundles stay under
  `tenants/<t>/patch/` with the existing trusted-key checks.

## 15. Metrics

- Median time from vendor release to published in the catalogue (target < 8 h).
- Fleet compliance % per tenant, and % of devices with fresh inventory.
- Install success rate per app / KB (first try, after retries).
- Mean time to remediate KEV items.
- Prompts shown, deferrals used, forced restarts.

## 16. Open questions

1. Windows test machines: a VM on our infrastructure (which host?), CI runners
   only, or a physical laptop?
2. Object store for production: Contabo S3 (pending) or a volume-backed
   `DLP_PATCH_REPO_DIR` for phase 1?
3. Pricing: is OS patching part of the base Patcher and the app catalogue /
   automation / compliance paid add-ons, as the current feature names suggest?
4. macOS: do we target customers with an MDM (then integrate via the MDM) or
   without (then accept notify-only for OS updates)?
5. Which 150 apps first: take them from the Offline Patcher bank pilot plus the
   top entries in our tenants' `device_software`?
