# Console help: Devices

Every machine, what is on it, and what you can do to it. Other sections:
[Home and Incidents](console-home-incidents.md), [Protect](console-protect.md),
[Reports](console-reports.md), [Settings](console-settings.md).

### Devices (`/devices`)
The fleet list, and each device's own page (`/devices/{id}`): health, agent version and
mode, policy bundle, coverage gaps, software, findings, EDR risk from connected tools, disk
and actions such as live query, isolate and release, retrieve a file, scripts, a remote
session and removing the agent. Wake-on-LAN, emergency stop and reading a disk recovery key
(with a reason, audited) are under Patches › Safety & software. **Add devices** (`/devices/add`, also `/enrollment`)
mints an enrolment code and shows the one-line install for Windows, macOS and Linux, or the
fleet route (Intune, GPO/SCCM, Jamf, Ansible).

### Patches (`/patches/needed`)
Needs the Patcher product. Tabs: **Needed** (what is missing, ordered by known exploitation
and a 0 to 100 priority score with its parts), **Deployments**, **Catalogue & intake**,
**Automation & rules** (auto-approve rules by vendor, product and version, a Patch Tuesday
trigger, a known-exploited fast track, holds, Windows Update for Business deferrals per
ring), **Safety & software** (blackouts and holiday calendars, pre- and post-install
scripts, the failure dead-letter queue, emergency stop, the self-service catalogue), and
**Trend**. Approvals are at `/patches/approvals`.

While a deployment waits for approval, the devices it covers download the package ahead of
time (nothing installs until it is approved). Its details show each device's download, such
as "Downloaded — waiting for approval", and the device panel lists them under "Before
approval". Turn it off for one deployment when you create it, or for the workspace under
**Automation & rules**, approval rules ("Download on devices before approval").

### Infrastructure updates (`/infrastructure/database`)
Needs Patcher. One tab per kind: databases, web servers and middleware, CPU microcode,
hypervisors, network devices. Compliance tiles, inventory against your advisory catalogue,
registered network devices (read now, back up), and changes with step-by-step progress:
approve or reject (not your own), continue past a gate or manual step, halt. Requesting a
change and registering a device are API-only. See
[features/19-servers-infrastructure-patching.md](../features/19-servers-infrastructure-patching.md).

### Coverage (`/devices/coverage`)
How much of the estate has an agent: every machine the workspace knows of (enrolled, or named
by the directory, MDM, a cloud account, an imported inventory, DHCP leases, SCCM, or an
active network scan from a designated agent) and the ones without an agent, by OS,
department and location, worst first. Coverage gaps per device (missed check-ins,
unsupported agent version, antivirus exclusions missing, encryption required).

### Software (`/software`)
What is installed, and on which devices, with CSV export.

### Vulnerabilities (`/vulnerabilities`)
Installed software matched to the imported vulnerability catalogue, with CVSS, EPSS and the
CISA known-exploited list, deadlines and exceptions.

### Scripts (`/scripts`)
Owners, admins and auditors. The script library, the editor, running a script on devices or
groups, the dry run of a detect/fix pair, and every run's output. Scripts have a tier
(read-only, change, high) that decides who may run them and their risk level in workflows.

### Data at rest (`/inventory`)
The data map: sensitive files found by the agents' disk scans, by label, path and device,
with document-fingerprint hits. Scans are incremental (unchanged files are not re-read; every
fourth scan is full). Findings carry the file's owner and a content hash.

### Remediation (`/remediation`)
Owners, admins, analysts and auditors. Act on data-at-rest findings in bulk: preview, then
encrypt, label, move, quarantine, delete (two-person) or ask the owner; history and undo.

### File integrity (`/fim`)
A quiet daily view of changes to system files every device watches (hosts, sudoers, cron,
services, start-up items), once the owner switches it on. A tripwire: changes are recorded
after they happen.

### Baselines (`/baselines`)
CIS-style configuration checks per OS, compliance per rule and per device, drift over time,
and remediations an administrator approves for named devices with a reason (applied once,
checked by reading the setting again, and reversible). Configuration only, never patches.
Not a complete or certified CIS benchmark.

### Remote sessions (`/remote`)
Every remote session asked for: who, which device, why, what the person at the device
answered, and how long it lasted. A session's own page is `/remote/{id}`.
