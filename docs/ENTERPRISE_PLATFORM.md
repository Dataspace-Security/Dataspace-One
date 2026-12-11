# Enterprise platform plan

Dataspace One is one console and one agent, with three modules. This file is
the delivery queue. A line is shipped only when the pillar file it names is
updated in the same commit as the code.

## Three modules, one platform

There is one agent, `dssone-agent`. It is the only program installed on a
managed machine. Endpoint, DLP, Patch, vulnerability assessment and recovery
are loops inside that process, not extra agents. A defect in one loop must
not stop the others. DLP still fails open. Patch, vulnerability action and
firmware recovery still fail safe: doubt means do nothing and report.

The modules stay distinct in the console. They share that one agent, device
inventory, identity, policy distribution, automation, audit and reporting.
The console stays six sections. A module is a group of those sections, not a
new sidebar entry.

| Module | What it owns | Console today | Licence key today |
| --- | --- | --- | --- |
| Endpoint | Devices, the agent, hardware and software inventory, grouping, device and USB identity, posture, remote diagnostics | Devices, plus Remote sessions | Not a separate grant. It rides on the agent the workspace already installs. |
| DLP | Discovery, classification, channel controls, policy, incidents | Protect, Incidents, and the DLP tabs under Devices (Data at rest, File integrity) | `dlp` |
| Patch | Updates, vulnerability mapping, rings, approval, recovery | Patches, inside Devices | `patcher`, on by default (`-patch=false` to disable) |

Shared services, not a fourth module: identity, policies, agent management,
inventory, workflow, automation, risk, audit, reporting, integrations,
monitoring. Home, Reports and Settings are those services.

How a single machine uses all three:

| What happened | Endpoint | DLP | Patch |
| --- | --- | --- | --- |
| Someone connects a USB device | Names the device | Decides whether the files may move | — |
| Someone uploads a confidential file | Names the device and the application | Detects the content and applies the verdict the channel can actually perform | — |
| A laptop has vulnerable software | Reports the installed version | — | Matches an update and deploys it only with a verification method |
| The agent is old | Owns install, heartbeat and removal | Keeps enforcing the last valid policy | Ships the new agent through the rollout rings |
| A device looks high-risk | Reports posture and last check-in | Scores data exposure | Raises that device in the patch queue |

Endpoint management here is not Jamf or Intune. Enrolment profiles, lock, wipe
and a store of our own stay out. Intune and Jamf remain integrations. USB
identification is Endpoint. USB file transfer is DLP.

[ADR-0013](adr/0013-dssone-naming.md) still records the naming decision (one
server, one agent, one CLI). [ADR-0018](adr/0018-three-modules.md) is the
product-count decision. The licence file still grants `dlp` and `patcher`
only.

Companion pages: [FEATURES.md](FEATURES.md), [features/patch-parity.md](features/patch-parity.md),
[PATCH_MANAGEMENT_SPEC.md](PATCH_MANAGEMENT_SPEC.md). The October readiness
note in [ENTERPRISE_READINESS.md](ENTERPRISE_READINESS.md) is historical. Read
the pillar file and the page, not that note, for what a customer can do today.

## How a feature ships

One feature, one commit, then a push of this branch (`docs/dss-patcher`).
`main` is not updated from this queue. `main` deploys, and merging it needs an
explicit yes.

A feature is finished only when:

- the behaviour matches the sentence in this file, and no wider sentence
- the tests that cover it were run, and a skip is not counted as a pass
- the console still has six sections (Home, Incidents, Protect, Devices,
  Reports, Settings). A new surface is a tab or a filter
- the support limit is written on the page that offers the action

## What “complete patch intelligence” means here

A catalogue row is not an installer. Every supported product names three
things before anyone can approve it:

1. How it is discovered (inventory, winget, apt/dnf, Apple softwareupdate, a
   vendor API, or an imported file).
2. How it is deployed (agent package, MDM, hardware manager, or a recorded
   manual step).
3. How installation is verified (the version or package state read back from
   the machine). A command exit code is not verification.

Firmware, BIOS, microcode, hypervisors, network devices, containers and
Kubernetes are first-class rows only when those three methods exist for that
product. Until then they stay catalogue gaps, not fake deployments.

## Rules that already bind the code

These stay in force for every feature below. They are the non-negotiables.

1. Confirm the installed version or package state after a patch. Do not mark
   compliant from the installer exit code.
2. High-risk rollouts go through a pilot ring, a health gate, a concurrency
   limit and a halt. No fleet-wide jump.
3. The last valid signed policy stays on the device when the server is
   unreachable, and events stay in the local spool until they are
   acknowledged.
4. A patch category without a deployment method and a verification method is
   not offered as an install.
5. A feature is not production-ready on the success path alone. The same
   change names what happens on crash, disconnect, a bad package and a
   retried job.
6. One tenant cannot read another tenant’s rows. RLS is the boundary.
7. A registered agent is not “protected”. The page says monitor, warn,
   justify, redact or block, and names the operating systems where that
   action is real.
8. A configuration change is not stored as an installed software patch.
9. Every approved change has a recovery artifact we hold before it runs: the
   previous package, a restore point, or a read-back of the current firmware.
   If the vendor has no uninstall or no firmware downgrade, we use that copy.
   If the hardware cannot give the copy back, or cannot write it, the change
   is refused. A vendor undo button is not required. A change with no artifact
   is not approved.
10. A device that stops checking in stays visible. Silence is not health.

## Out of this queue

These are not gaps to file as features. Building them would be a different
product.

- Inline network proxy, CASB, or a mail gateway (MTA).
- Scanning databases or object storage from the server (DSPM).
- A phone agent, lock, or wipe.
- An MDM of our own. Intune and Jamf stay integrations.
- A second agent, or a separate vulnerability appliance. Assessment runs in
  `dssone-agent` on that machine only.
- Finding machines that have no agent.
- A malware engine (YARA or otherwise).
- Calling NVD, FIRST or any other feed from the agent. The server distributes
  a signed catalogue. The agent matches it locally, including while offline.
- Merging to `main`, freezing the separate Offline Patcher repo, and the
  Windows lab (real MSI, Windows 10/11 VMs, Postgres HA). Those need machines
  or an explicit deploy decision this tree does not have.
- The Windows minifilter and the macOS Endpoint Security extension. Scaffolding
  exists. Signing and the entitlement block them.
- User behaviour analytics that needs a long baseline before it can be honest.

## Delivery queue

Each numbered item is one push. Items 1–14 can be built in this repository
on the agent, the server and the console we have. Items 15–22 are the extra
capabilities that also fit, after the first fourteen, still without crossing
the boundary list above.

### 1. Console says what the product does — done

Recorded in [features/14-console-ux.md](features/14-console-ux.md). The six
sections are unchanged.

- New policy opens on the template gallery. Blank policy starts the editor.
  `/policy-templates` redirects there. Cancel still returns to the list.
- An AI-response rule that says block, quarantine or justify tells the
  operator the reply was already shown. The server still refuses justify on
  channels that cannot ask.
- Software says the Windows uninstall list. macOS and Linux report nothing.
- Patches has one tab strip. The fifth tab is Trend. Compliance keeps the
  word Reports.
- Agent update mode (Automatic or Hold at pilot) sits on Publish & rollout.
  Security controls keeps a status line.
- Settings groups: People & sign-in, Break-glass, Security controls (risk
  scoring is a tile in that group, not a section of the security page).
  Notification preferences stay a settings tile. The bell stays the inbox.
- Home’s “People with the most risk” links to the Adaptive watchlist.

### 2. `dssone-agent doctor` — done

`dssone-agent doctor [-data-dir] [-fix]` runs the checks in
`internal/doctor` on the machine. `-fix` re-enables a stopped agent service
and turns automatic time on. It does not set the clock and it does not issue
a certificate. A remaining attention or failed line exits 1. Recorded in
[features/13-production-readiness-operations.md](features/13-production-readiness-operations.md).

### 3. Devices that have gone quiet — done

Home counts machines past a healthy check-in and names the reason: no
heartbeat, uninstalled, or retired. Each count opens Devices already
filtered to that reason. The Devices status says the same words. A machine
that is still checking in is not in the count. No heartbeat history was
added here.

### 4. Catalogue method and verification — done

Every catalogue row and every deployment row shows how the package is
found, installed and checked, and the recovery or "none". Approval of a
high-impact package stops while the check is empty. A configuration
remediation is labelled configuration, not an installed patch. BIOS,
motherboard firmware and GPU firmware stay refused.

### 5. Custom label as a policy condition — done

A policy matches a label this workspace defined, by name. The editor lists
those labels beside the built-in ones. Automatic classification still does
not emit a workspace label, or HIGHLY_RESTRICTED. `dssonectl` without a
tenant bundle still reads only the built-in names. Recorded in
[features/01-detection-classification.md](features/01-detection-classification.md).

### 6. Channel support matrix — done

Policies → Channels lists each channel and, for Windows, macOS and Linux,
whether the endpoint can block, warn, justify, redact, or only record.
The policy editor reads the same table and explains a verdict the system
cannot perform before save. The table does not add enforcement. Recorded
in [features/04-policy-enforcement.md](features/04-policy-enforcement.md).

### 7. Fifth classification level, only as an operator label — done

HIGHLY_RESTRICTED is a built-in rank above RESTRICTED. A person, a policy, or
a custom detector that names it can set it. Automatic classification still
returns RESTRICTED for the built-in detectors. Recorded in
[features/01-detection-classification.md](features/01-detection-classification.md).

### 8. More built-in detectors — done

`nhs_number`, `es_nif` (Spanish DNI and NIE) and `nl_bsn` are checksum
detectors. Each needs the words that name it, and a changed check digit does
not match. They classify as Restricted. Automatic classification still does
not emit Highly Restricted. Recorded in
[features/01-detection-classification.md](features/01-detection-classification.md).

### 9. Patch failure reason on the deployment — done

A device that failed, is not applicable, or is waiting for reboot shows a
class (not applicable, signature, hash, disk, timeout, reboot pending,
verification mismatch, retry exhausted, or no reason reported) plus the
agent's text and the package's recovery limit. An empty detail is still a
sentence. `targetFailureLine` in `web/console/src/lib/patch.ts`.

### 10. Offline policy and spool, stated on the device — done

The device page's protection list shows the bundle the agent last reported,
and says when that is the last bundle offered to it. Event delivery shows the
spool depth. When the agent refused the last event because the spool was full
of events that must be kept, the line says it cannot accept another. Those
events stay on disk. `health_spool_blocked` (migration 0371) and
`deliveryItem` in `web/console/src/lib/coverage.ts`.

### 11. Agent update failure leaves the previous agent running — done

A failed swap puts the previous binary back on the service path. Windows
moves the running binary aside first and moves it back when the new file
cannot take the path (`TestWindowsInstallPutsTheOldBinaryBackWhenTheNewOneCannotTakeItsPlace`).
Linux and macOS replace the file with one rename after keeping a copy, so a
failed install never clears the path. The path is empty only when Windows
cannot move the old binary back; the bytes are then `dssone-agent.exe.prev`,
and doctor does not copy them. A version that starts and then dies is restored
on the next start, on every OS. Written in
[deploy/README.md](deploy/README.md).

### 12. Emergency halt is one control — done

One workspace row, `patch_install_halt` (migration 0372), stops new patch
installs: the dispatcher leaves pending targets pending, a staged install is
not triggered, a failed machine is not retried, and a new deployment is
refused. An install already running is not cancelled. The first person to
halt it, and when, stay on the row until it is cleared; both changes are
audited (`patch.install_halt`, `patch.install_resume`). Pausing one
deployment is unchanged. The button is on the Patches page.

### 13. Maintenance window on the calendar the device is in — done

The device page shows the next open or the close, in the window's timezone
(`NextOpen`). A non-emergency install outside that window is refused. An
emergency deployment is the bypass: dispatch does not hold it, and both the
activation and an install started outside the window are audited with
`bypasses_maintenance_window`. An unknown timezone does not count as inside
the window.

### 14. Idempotent patch job — done

A retried command for the same deployment and device does not start a second
install. A target that is installing, installed, or waiting for a restart
keeps that state when the same assignment is delivered again. A failed
target still starts over when the server assigns it again. The duplicate
reports the state read from the machine's inventory (`read back from the
machine`), or the recorded state when the machine does not show it yet.

### 15. Print watermark, where the print channel can see the job — done

The print collector sees the job, not the page, so no page is stamped. Windows
records who printed and the classification when one matched. The policy note
and the event both say the page was not stamped. macOS and Linux do not see
the job. A failed stamp is not reported as a watermark.

### 16. OCR for a bounded image — done

An image or a scanned page is read on the same detection path as PDF text,
up to the inspection cap and the OCR cap (20 MB, ten images in one PDF).
Over either cap the event says "the file was not read" and the image bytes
are not scanned. A disk walk does not OCR images.

### 17. Check-in history — done

A heartbeat that changes the agent version or the policy version, or that is
the first in an hour, is stored: time, agent version, policy version. The
device page lists the newest 48. The retention sweep deletes rows older than
the tenant's event window, the same cutoff it uses for events.

### 18. Driver and runtime rows in the catalogue — done

A driver row says how it is found (the INF name recorded at install; the
agent does not list the driver store), how it is installed (`pnputil`), and
how it is checked (the inventory's driver item matches that INF name).
Recovery is none. A runtime the inventory already reads (.NET, Java, Visual
C++, Python, Node.js, from the Windows uninstall registry or a Linux package
name) has the same three lines, and the check is the version read back.
BIOS, motherboard firmware and GPU firmware are not rows, and approving one
is refused.

### 19. Server ring — done

A deployment with ring mode `servers` includes only devices tagged server.
Concurrency is one unless the operator sets a higher number. The deployment
carries a maintenance window, and an install outside it waits. Cluster
drain, a database backup and load-balancer changes are not done; the change
record says they stay manual.

### 20. The agent assesses vulnerabilities on its own machine — done

The agent matches the OS version it can read, and the packages and
applications it listed, to a catalogue the workspace imported. The catalogue
is signed with the policy signing key. The page shows the source, when it
was imported, and the record count. A finding exists only when that version
was read on that machine. The agent does not scan the network and does not
call NVD. Offline, it uses the last catalogue whose signature still verifies.

### 21. Intune or Jamf posture, read-only — done

A workspace connects either Intune or Jamf. A read fetches the managed-device
list or the computer inventory and matches hostnames to devices here. The
device page quotes the state the MDM sent, and says when MDM is not
connected, when no read has run, or when this device was not in the last
read. The client refuses every address except those two reads. It does not
enrol, lock, or wipe.

### 22. SIEM and ticket destinations that are still webhooks — done

Splunk HEC was already a destination. LogScale HEC is the same event post,
signed only by the ingest token, on `/api/v1/ingest/hec`, with
`Authorization: Bearer`. It uses the webhook client, so the https rule, the
reach check, and the refusal of redirects are unchanged. A failed send does
not move the cursor, which is the retry the forwarder already does. No new
ServiceNow or Jira client was added.

### 23. Recovery we hold, including firmware the vendor cannot undo — done

Before a firmware write, the agent stores a copy of the image it read from
the device. If the hardware does not return that image, the write does not
start. A package that is already installed holds the version that was read;
a version with no file is not put back as if it were a copy. After recovery,
the result is rolled back only when the version read then equals the version
that was held. A mismatch is reported as not rolled back.

## Later, still in scope, not in this queue yet

These can be added later because they sit on the agent or the server. They
are too large to pretend they are the next commit.

- Disk discovery exclusions are named on Data at rest. The scan already
  resumes, throttles, and lists where sensitive files sit. A directory
  name or a path is skipped; a pattern that would skip a whole disk is
  refused. The list rides the next published policy bundle. Still endpoint
  files the agent can read. Not NAS, not mail stores, not databases.
- Exact data matching is already a product surface. A long fingerprint now
  also indexes verbatim passages, capped at 2,048, spread across the
  document. Two passages copied elsewhere match; one does not. The 8 MB
  cap is unchanged, and a policy similarity floor still means that fraction
  of the whole document. Not a fuzzy hash, and not a match past the cap.
- Container images are read from a registry catalogue or a Kubernetes pod
  list the workspace connects. The host is the operator's; the path is
  fixed. Image names are kept, at most 100. The agent does not SSH into
  nodes, and nothing is executed in the cluster.
- A virtual machine is patched by the agent on that machine. Managed
  databases and managed Kubernetes are names read from the cloud API the
  workspace connects. The path is fixed. Nothing is installed.
- A package the operator already has enters the catalogue only after its
  SHA-256 matches and a detached signature under a trusted key verifies.
  A miss is refused before any catalogue row is written. The row is
  quarantined, not approved. The upload is capped at 32 MB.
- A site origin counts each time a device is sent there. Peer cache stays
  off until that count is at least one, and this build still does not
  serve package bytes from a peer after the site has been measured.
- A script from the console is already approved, signed with the tenant
  key, bounded by a timeout, and logged. An unsigned job is refused before
  it runs. There is no path that queues a script body the agent has not
  verified.

## Acceptance, applied to each item

DLP work is done when the channel’s real action is tested on each OS it claims,
offline behaviour is tested where the agent enforces, and a cross-tenant read
is refused.

Patch work is done when applicability, signature, hash, approval, read-back of
the endpoint, reboot state, a duplicate delivery and a halt are tested, and
the recovery limit is visible.

Platform work is done when the failure path in the feature’s own tests has
run. A 100,000-device load test, a restore drill and a control-plane failover
are not claimed by any item in this queue. Pillar 13 still owns those, and
they are not done.
