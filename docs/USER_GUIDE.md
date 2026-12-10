# Dataspace One (DSS One): user guide

What you can do with the product today, written for the person using it: an **owner**
setting up a workspace, an **analyst** working what it finds, an **auditor** signing off on
it, and an **employee** whose laptop runs the agent. For the engineering status of every
capability, see [FEATURES.md](FEATURES.md) and [features/](features/); for which channel
blocks on which operating system, the generated [support matrix](SUPPORT_MATRIX.md); for
each console page, the console help: [Home and Incidents](help/console-home-incidents.md),
[Protect](help/console-protect.md), [Devices](help/console-devices.md),
[Reports](help/console-reports.md), [Settings](help/console-settings.md).

## Contents

- [What it is](#what-it-is)
- [What blocks, and where](#what-blocks-and-where)
- [Signing in and who can do what](#signing-in-and-who-can-do-what)
- [Creating a workspace and the first run](#creating-a-workspace-and-the-first-run)
- [For owners: setting up the workspace](#for-owners-setting-up-the-workspace)
- [Finding sensitive data](#finding-sensitive-data)
- [Where data can leave](#where-data-can-leave)
- [AI usage](#ai-usage)
- [Policies](#policies)
- [For analysts: incidents, approvals and insider risk](#for-analysts-incidents-approvals-and-insider-risk)
- [Data at rest, cloud files and remediation](#data-at-rest-cloud-files-and-remediation)
- [Devices: inventory, coverage, app control and baselines](#devices-inventory-coverage-app-control-and-baselines)
- [Patching and vulnerabilities](#patching-and-vulnerabilities)
- [Automation: workflows and playbooks](#automation-workflows-and-playbooks)
- [Reports and insights](#reports-and-insights)
- [For auditors: compliance and evidence](#for-auditors-compliance-and-evidence)
- [For employees: self-service](#for-employees-self-service)
- [Privacy](#privacy)
- [Integrations](#integrations)
- [Running it: hosted, self-hosted, air-gapped](#running-it-hosted-self-hosted-air-gapped)
- [Mass deployment](#mass-deployment)
- [What is not built yet](#what-is-not-built-yet)

## What it is

One agent on each Windows, macOS or Linux machine, and one console. Three products share
them: **DLP** (finding and controlling sensitive data), **Patcher** (OS, application,
driver, firmware and infrastructure patching) and **Vulnerability** (matching what is
installed to known vulnerabilities). They are sold as the DLP, Patch & Vulnerability and
Unified editions. You run it as the hosted multi-workspace service, or install it yourself
(Kubernetes, one VM, or a network with no internet).

The design choice that matters: **detection, classification and the policy decision happen
on the device**, against a signed policy bundle cached there. The control plane hands out
policy and collects what happened; it is never in the path of allowing or stopping a copy.
A device that loses contact keeps enforcing the bundle it has and keeps at least seven days
of events to send later. File contents do not leave your network for a decision.

## What blocks, and where

Read this before you switch any rule from monitor to enforce.

| | Windows | macOS | Linux |
|---|---|---|---|
| Browser uploads and pastes, AI prompts, webmail and Outlook | Blocks | Blocks | Blocks |
| Clipboard, print, git push, a paste into a Remote Desktop session | Blocks | Blocks | Blocks |
| Copy to USB or a network share | Records | Not seen | Blocks |
| Bluetooth, messaging apps, FTP/SFTP clients | Records | Records | Blocks |
| Files written in watched folders | Records; a quarantine verdict moves the file to the vault after | Not seen | Records; a quarantine verdict moves the file to the vault after |
| Saved screenshots | Read and moved to the vault on Block, after the fact | Read and moved to the vault on Block, after the fact | Read and moved to the vault on Block, after the fact |
| A disallowed program starting | Prevented only through the generated AppLocker/WDAC policy; otherwise ended about a second after it starts | Ended about a second after it starts | Prevented |

Windows and macOS cannot block the middle rows because the kernel components that would do
it (a Windows minifilter and a macOS Endpoint Security extension) are built but **not yet
signed by Microsoft and Apple**, so they are not loaded. Until then, the honest stance there
is monitor for those channels. The full table, cell by cell with the reasons, is the
[support matrix](SUPPORT_MATRIX.md).

## Signing in and who can do what

### Ways to sign in

The card is the work email and **Continue**. Every other door is drawn only when this
deployment can complete it. The full list, and what support checks when a code never
arrives, is [help/signing-in-and-workspaces.md](help/signing-in-and-workspaces.md).

- **Work email and a 6-digit code.** Good for ten minutes, single-use. Signs in an account
  that already exists.
- **The workspace's own single sign-on**: Google Workspace, Microsoft Entra ID, Okta or a
  SAML provider, set per workspace under Settings › Sign-in & SSO.
- **Directory (LDAP / Active Directory)**: your directory user name and password, checked
  over LDAPS against the workspace's own directory. Groups map to roles. The workspace's MFA
  rule still applies.
- **Continue with Google**, when the deployment and the workspace allow it.
- **Email and password**, only on a private single-workspace install.
- **Passkey** and **owner recovery**, under More options, where the deployment has them.
- **Service accounts, API keys and OAuth clients** are for scripts and integrations, not for
  a person at the card. Every token expires and records when it was last used.

### Roles

- **Owner**: everything an admin can do, plus the plan, roles, privacy switches, LDAP, file
  recovery, support bundles and emergency approvals.
- **Admin**: configures everything: sign-in, policies, devices, integrations, retention.
- **Analyst**: works incidents, decides requests, queries a device live, runs workflows.
  Does not necessarily see evidence or real names unless granted.
- **Auditor**: read-only across almost everything, including what others can act on.
- **Employee**: only their own pages, My activity and My requests (see
  [For employees](#for-employees-self-service)).

**Custom roles** add permissions to a person's built-in role (never remove any), for
separation of duties, for example one person may approve patches and another deploy them.
An identity-provider group can carry a custom role. Settings › Roles.

### More access for a while

- **Just-in-time access** (Settings › Just-in-time access): ask for a role's permissions, or
  one permission, for 15 to 480 minutes with a reason. Someone else approves; it ends on its
  own.
- **Break-glass** (Settings › Break-glass): emergency, time-boxed and audited elevation; see
  [runbooks/break-glass.md](runbooks/break-glass.md).
- **Two-person changes**: risky settings changes wait for a second person under Incidents ›
  Requests.

### Your own account

Settings shows every place your account is signed in, with **End session** on each except
the one you are using. **Sign-in history** shows your own sign-ins and refusals; owners,
admins and auditors see everyone's.

## Creating a workspace and the first run

On a server with sign-up on, **Create a workspace** asks for your name and a work email
(personal mailboxes are refused). The organisation name comes from the email's domain, the
first workspace keeps its data in India, and the plan starts as a 15-day Team trial. Details:
[help/signing-in-and-workspaces.md](help/signing-in-and-workspaces.md).

The first time an owner or admin signs in to an empty workspace, Home hands over once to
**Get started** (`/welcome`), a four-step checklist whose ticks are read from what the
workspace has actually done:

1. **Install the agent on your own laptop.** Mint an enrolment code and run the install
   command shown for Windows, macOS or Linux. The step ticks when the first device checks
   in.
2. **Publish a starter bundle in monitor mode.** Starter policies for an Indian deployment
   (Aadhaar or PAN uploaded to the web, labelled files to removable media, Indian
   identifiers in AI prompts) that warn or log and block nothing.
3. **Watch the first signals.** Events update live, with links to Events and Incidents.
4. **Invite your team.** Ticks once a second console user exists.

**Skip for now** records that you said not now; the next administrator still sees the
checklist until the workspace has finished it.

## For owners: setting up the workspace

The settings an owner usually works through in the first week, each on its own page under
Settings ([console help](help/console-settings.md)):

- **Sign-in**: SSO or LDAP, allowed domains, two-step codes, and SCIM for users and groups.
- **People and structure**: invite members, custom roles, approval policies (who approves
  what, in stages, with SLAs and escalation), business units, departments and locations.
- **Privacy**: the employee notice, pseudonyms and four-eyes reveal, monitoring-scope
  exclusions, records of processing ([Privacy](#privacy)).
- **Policy context**: business hours, the corporate network, sites, and how recently a device
  must be patched, which policy conditions compare against.
- **Security controls**: tamper protection, uninstall codes, the enforcement kill switch.
- **Retention and legal hold**.
- **Branding and quotas**: your product name, colours and logo on the console and the
  browser prompts; the device, API-call and storage quotas.
- **Billing**: plan, edition, invoices.
- **Support bundles**: on the Settings page, owner only. You choose what goes in, consent is
  recorded, and the zip is redacted.
- **Partner access**: let a managed service provider work in your workspace, and revoke it.

## Finding sensitive data

- **Validated detectors.** Aadhaar, PAN, GSTIN, IFSC, UPI handles and payment cards checked
  with their real checksums (Verhoeff, Luhn), plus cloud keys, tokens and private keys.
  Matches are masked before they are stored as evidence.
- **Confidence, not yes/no.** Confidence depends on the validator, the words around a match
  (supporting or arguing against it) and corroborating signals. The detector set is
  measured against a labelled corpus on every change (match precision 98%, recall 100%).
- **Your own data.** Exact data matching against a dataset you upload (stored salted and
  hashed), fingerprints of your own documents, and your own patterns (Protect › Data types).
- **Text from documents, archives and images**, including OCR.
- **Signed content updates** without a product release, verified by every agent.
- **Labels.** Public, Internal, Confidential, Restricted and your own labels, set by
  detection, by a person, or by a **classification rule** (by user, directory group or
  process). With **label inheritance**, a copy of a labelled file keeps the higher label.
  Every label has a history; lowering one needs a justification (and, if the workspace
  says so, a second person); labels set by hand come up for review. Settings ›
  Classification.
- **True file type.** A policy can match what a file's bytes are, and a file whose name
  claims another type.

## Where data can leave

Files written in watched folders, USB and removable media (identified by hardware serial),
network shares, cloud-sync folders, the clipboard, print, browser uploads and pastes, AI
prompts and replies, webmail and Outlook, git push, screenshots, Bluetooth, messaging apps,
Remote Desktop, and FTP/SFTP/SCP clients. What each one does on each operating system is in
[What blocks, and where](#what-blocks-and-where) and the [support matrix](SUPPORT_MATRIX.md).

Highlights:

- **Print** is held until decided on all three systems: printer allow and block lists, page
  limits per job and per day, approval before printing, and print-to-PDF files decided as
  files. Printed-page watermarks on Linux and macOS (PostScript and text jobs); not on
  Windows yet.
- **Screen**: a screen watermark (person, device, time) on all three; a screenshot copied to
  the clipboard is cleared on Block; saved screenshots are read and moved to the vault. No
  system prevents the capture itself.
- **Read versus write** rules on the same device ("read from this USB drive, never write").
- **Disk scanning** of what is already on a laptop, incremental and idle-aware.

## AI usage

- **Browser AI assistants**: prompts and pastes are judged at the moment of submission, with
  block, warn, ask for a reason, approve, or **redact and allow** (mask the sensitive part
  and let the question through). The list of AI sites updates without an extension release.
- **AI replies** are recorded and can be flagged, never stopped (they have already appeared).
- **Desktop AI apps**: a copy into one is the clipboard channel.
- **AI host tiers and MCP processes**: label AI hosts enterprise or consumer, and name MCP
  server processes, for policies.
- **Direct API calls (partial)**: the agent can run an optional local proxy that judges calls
  to the OpenAI and Anthropic APIs; a program has to be pointed at it. A script that is not
  configured to use it is not seen.

## Policies

A policy matches conditions and applies a verdict.

- **Verdicts**: allow, log, warn, **justify** (ask for a business reason, then allow and
  record it), **approve** (hold for an approver: browser uploads, AI prompts, print jobs),
  block, quarantine, and **encrypt** (the file is encrypted so only the workspace's devices
  open it; an owner can recover it). Modifiers: redact-and-allow, strip macros from an
  uploaded Office file, hash-only evidence.
- **Conditions**: channel, data types, labels, destinations (named lists like "GenAI
  services"), operation, true file type, people and groups, and context: business hours,
  on or off the corporate network, site and country, the person's risk band, the device's
  compliance (disk encrypted, agent healthy, patched recently), and the file's owner or
  department. An unknown fact never satisfies a condition.
- **Schedules**: a policy can be active from and until a time, on the device's clock.
- **Warnings**: saving tells you when a rule can never fire because another wins, or when two
  rules disagree. It never blocks the save.
- **Simulate** a change against past events before publishing.
- **Signed, versioned bundles** rolled out ring by ring (Protect › Publish & rollout): promote,
  halt or roll back. Devices refuse an older bundle.
- **Monitor first.** A new rule records what it would have done. Switch to enforce ring by
  ring once you have read those records.
- **Adaptive**: a watchlist and "stricter on repeat", off until the owner turns them on, and
  only ever stricter for a fixed time.

## For analysts: incidents, approvals and insider risk

- **Incidents** are deduplicated, with an explainable risk score: every point traces to a
  named reason (label, destination, out of hours, privileged account, repeat offender, EDR
  risk on the device). Statuses new, triaged, investigating, waiting, escalated, resolved
  and closed, with a history of every move. Assigning starts an SLA (4 hours high, a day
  medium, five days low) with escalation.
- **Events** show the context a verdict was decided in, and group into one user action ("one
  of N events in this action").
- **Chains and repeat offenders**: the same person or file across channels within 72 hours;
  people over the repeat threshold.
- **Tickets and reports**: create a ticket in ServiceNow, Jira, Freshservice, Zendesk or a
  webhook; download a CERT-In report with the 6-hour deadline; draft a breach notification.
- **Approvals** (Incidents › Approvals): one inbox for every request, with stage progress.
  Decide what is yours to decide; the requester never decides their own.
- **Insider risk** and **Insights › Behaviour**: indicators for a person to review, never an
  automatic action. You can mark one reviewed or dismissed; nothing changes a device or
  someone's access.
- **Live query** a device from its page, within a fixed set of safe questions.
- **Names**: where the workspace uses pseudonyms, ask to reveal one on an incident; a second
  person approves.

## Data at rest, cloud files and remediation

- **Data at rest** (Devices › Data at rest): sensitive files found by the agents' scans, with
  owner, content hash, and flags for stale, duplicate and orphaned files.
- **Cloud and database connectors** (Settings › Integrations): Microsoft 365 (OneDrive,
  SharePoint), Google Drive, Dropbox, Box and PostgreSQL tables, scanned after the fact on a
  schedule. Each finding shows owner, exposure (public, external, internal, private) and
  sharing. With a connector's remediate switch on, you can remove a public link or external
  sharing, apply a label, or notify the owner. Starts monitor-only.
- **Remediation** (Devices › Remediation): pick findings by label, path, dataset or device;
  preview; then encrypt, label, move, quarantine, delete (always two-person) or ask the
  owner. Moves and quarantines can be undone for 14 days. Owners get clean-up tasks with a
  deadline.

## Devices: inventory, coverage, app control and baselines

- **Devices** and each device's page: health, software, findings, EDR risk, encryption, and
  actions (live query, isolate, retrieve a file, scripts, remote session, remove the agent).
- **Coverage**: every machine the workspace knows about, from the agents, the directory, MDM,
  cloud accounts, DHCP leases, SCCM, or an opt-in network scan from a designated agent, and
  which have no agent. Gaps: missed check-ins, unsupported agent version, antivirus
  exclusions missing, encryption required.
- **Device groups**: static, or dynamic by a rule (OS, tag, site, department, hardware,
  software, health and more), used by policies, rings, maintenance windows and reports.
- **App control** (Settings › App control): block or allow programs by hash, path, name or
  publisher; learning, audit and enforce modes; local administrators; privileged and portable
  launches; temporary authorisation for one device. What it can prevent differs per OS (see
  the table above).
- **Baselines** (Devices › Baselines): CIS-style configuration checks, drift, and remediation
  only where an administrator approved it for named devices.
- **Disk encryption**: BitLocker, FileVault and LUKS status; BitLocker recovery keys escrowed
  and readable only with a permission and a reason.
- **File integrity**, **scripts** and **remote sessions** (with the person's consent unless the
  device is a server or kiosk).

## Patching and vulnerabilities

Needs the Patcher product (Devices › Patches and Infrastructure updates).

- **What is missing**, ordered by known exploitation (CISA KEV) and a 0 to 100 priority
  score you can read the parts of; Insights adds a weekly "fix these first" plan.
- **Deployments** through rings with approval, verification, auto-pause, halt and rollback;
  signed bundles carrying CVEs, restart need and declared recovery.
- **Windows**: Windows Update for Business deferrals per ring, WSUS items, and staying out of
  ConfigMgr's way. **Linux**: repository upgrades pinned to a version, Snap and Flatpak, live
  patch counted. **Firmware** through fwupd on Linux.
- **Safety**: blackouts and holiday calendars, pre- and post-install scripts, failure
  classification with retries and a dead-letter queue, emergency stop, Wake-on-LAN, restart
  prompts that wait for the end of a call.
- **Rules**: auto-approve by vendor, product and version; a Patch Tuesday trigger; a
  known-exploited fast track.
- **Self-service catalogue**: approved apps, required or available per group.
- **Servers** (Settings › Servers): clusters patched one member at a time, drained and checked.
- **Infrastructure updates**: databases, web servers and middleware, microcode, hypervisors
  (vCenter, Hyper-V, Proxmox) and network devices (FortiGate, PAN-OS, Cisco IOS-XE, SSH), each
  change approved by a second person and run inside a window.
- **Containers and cloud** (Settings › Containers and cloud): image vulnerabilities and SBOMs,
  signatures, an admission webhook to keep unapproved images out, rolling Kubernetes node
  maintenance, and provider-managed database and Kubernetes updates.
- **Vulnerabilities** (Devices › Vulnerabilities): installed software matched to the
  catalogue you import, with CVSS, EPSS and KEV.

Limits: macOS OS updates are found but not installed through MDM; several infrastructure and
container settings are API-only; nothing here has been run on a live customer fleet.

## Automation: workflows and playbooks

- **Workflows** (Settings › Integrations › Workflows): start on a schedule or an event
  (incident, coverage gap, missing known-exploited patch, failed install, approval decided);
  typed conditions; actions such as notify, ticket, assign, tag, run a script, deploy a patch,
  isolate, pause a rollout. Every action has a risk level: R0 to R2 run, R3 needs a
  pre-authorisation by someone other than the author or an approval, R4 needs an approval and
  a recovery plan. Dry runs, bounded targets, a stop rule, and a log per run.
- **Playbooks**: the simpler rule for incidents (notify, ticket, assign, tag).

## Reports and insights

- **Reports** (Reports › Reports): six executive and ten operational reports for any period,
  compared with the previous one; a custom builder; saved and shared reports; schedules; CSV,
  Excel and PDF; expiring share links.
- **Insights** (Reports › Insights): fix-these-first, behaviour indicators, remediation
  proposals (submitted for approval, never run from here), data exposure, platform health,
  fleet optimisation, compliance evidence and executive trends with forecasts. Plain
  statistics with the working shown; no model, nothing enforced.

## For auditors: compliance and evidence

- **Compliance** (Reports › Compliance): controls per framework (DPDP, RBI, CERT-In, SEBI,
  IRDAI, PFRDA, ISO 27001, PCI DSS, GDPR, CCPA, LGPD, HIPAA, SOC 2, NIST CSF 2.0, CIS Controls
  v8, patch controls), each backed by a live probe and linked to the report or page that
  evidences it. A control nothing can evidence says so.
- **Report packs**: one signed PDF per framework, on demand or scheduled.
- **Audit log**: hash-chained; verify it in the console or with `dssonectl verify-audit`.
- **Point-in-time archive**: how compliant you were on a past date, frozen as it was.
- **Data-subject requests**: find, export and erase a person's data (erasure waits while a
  legal hold is on).
- **Records of processing**, **sign-in history**, the **threat model** (Settings › Threat
  model) and **backup verification** that opens every encrypted value.

## For employees: self-service

If your workspace gives you a console account with the employee role:

- **My activity**: your own recent events, in plain words (unless the workspace hides them).
- **My requests**: ask for USB access, a DLP exception or software; follow it; withdraw it.
  When the browser blocks or warns you, its message links straight here.
- Available in English, Hindi, Marathi, Tamil, Telugu, Bengali, Kannada and Gujarati.

Approving your request records the decision and tells you; an administrator then makes the
change. The employee notice page (`/notice/<workspace>`) says what is recorded about you and
what never is.

## Privacy

- **Pseudonyms** instead of names until a case needs them, and **four-eyes reveal**: one
  person asks, a different person approves, for a limited time, both audited.
- **Monitoring-scope exclusions**: folders, sites and weekly time windows the agent does not
  observe at all.
- **Hash-only evidence**: keep counts and a hash, no fragment of the content.
- **Every evidence view audited**, and **records of processing** generated for the DPO.

Details: [features/22-privacy-controls.md](features/22-privacy-controls.md).

## Integrations

- **SIEM** out (Splunk, Sentinel, Elastic, QRadar, Wazuh, LogScale, syslog, webhook) and in
  (status updates, alerts, isolate, indicators).
- **Ticketing**: ServiceNow, Jira, Freshservice, Zendesk, webhook.
- **EDR**: Defender for Endpoint, CrowdStrike Falcon, SentinelOne: risk on the device, and
  containment only through a second person's approval.
- **Hypervisors and monitoring**: vCenter, Proxmox, Hyper-V, Zabbix.
- **Machines**: API keys, OAuth client credentials, event streams, webhooks.
- **Directory and MDM**: SCIM, LDAP, Intune and Jamf posture (read only).

All connections have a test button and appear on Settings › Integration health. Each is
tested against a fake of the vendor's API; your first connection is the real test.
Details: [features/12-integrations.md](features/12-integrations.md).

## Running it: hosted, self-hosted, air-gapped

- **Hosted**: the multi-workspace service; choose the data region when you create a workspace.
- **Self-hosted**: the same image, with the [Helm chart](deploy/helm.md) on Kubernetes or the
  [appliance](deploy/appliance.md) on one VM; [sizing](deploy/SIZING.md); upgrades with a
  backup first and rollback by restore ([runbook](runbooks/upgrade.md)); point-in-time
  recovery ([runbook](runbooks/pitr.md)); the key-encryption key in Vault, AWS KMS, Azure Key
  Vault or Google Cloud KMS ([HSM.md](deploy/HSM.md)); [regions](deploy/regions.md).
- **No internet**: the air-gapped install bundle, monthly signed content bundles and offline
  licence renewal ([deploy/airgap.md](deploy/airgap.md)).
- **Isolation and integrity**: forced row-level security per workspace, envelope encryption
  with your key, a hash-chained audit log, reproducible signed builds.
- **Licensing** only stops enrolling new devices past your term or seat count; it never stops
  protection that is already running.

## Mass deployment

Every route runs the same `dssone-agent install`, so settings have the same names everywhere
(enrolment code, server, proxy, extension URL). Guides:
[Intune](deploy/intune.md), [Group Policy and SCCM](deploy/gpo-sccm.md),
[Linux packages](deploy/linux.md), [Jamf](deploy/jamf.md),
[browser extension](deploy/browser-extension.md), [golden images and VDI](deploy/golden-images-vdi.md),
[proxies and PAC files](deploy/proxy.md), and the index [deploy/README.md](deploy/README.md).
An Ansible role is in `deploy/ansible`.

None of these routes has been run against a real fleet yet; pilot on a few machines first.
The Windows and macOS binaries are not signed until the certificates arrive, so expect
SmartScreen and Gatekeeper warnings and allow-list by hash meanwhile.

## What is not built yet

The short list is the public [What is not built](../web/site/docs-src/not-built.md) page. The
biggest items: blocking file, USB, Bluetooth and messaging channels on Windows and macOS
(needs Microsoft and Apple signing); macOS OS updates through MDM; rights management for
files sent outside the workspace; an independent penetration test and certifications;
live-tenant verification of the connectors; and a 100,000-endpoint load test.
