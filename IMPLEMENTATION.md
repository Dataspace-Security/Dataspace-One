# Dataspace One: Production Implementation & Operations Guide
*A comprehensive execution playbook for deploying combined Endpoint DLP and Vulnerability Patch Management across an Indian Interior Design Enterprise.*

---

## 1. Environment & Architecture Overview

* **Organization:** Interior Designing Enterprise (India).
* **Endpoints:** 150 Windows 10/11 Laptops (90% on-premises across 4 branch studios, 10% hybrid/field).
* **Storage Infrastructure:** 4 On-Premises Windows Storage Servers (~30 TB each = **120 TB total** across 4 studio locations), hosting CAD drawings (`.dwg`, `.dxf`), BIM models (`.rvt`), 3D scenes (`.skp`, `.3ds`), PDF blueprints, and project estimation/BOQ spreadsheets (`.xlsx`).
* **Platform Topology:** Dataspace One combined binary (`dssone-server`, `dssone-agent`, `dssonectl`), single PostgreSQL 16 database with forced Row-Level Security (RLS), and Chrome/Edge MV3 browser extension.

### Core Policy Requirements
1. **OneDrive $\to$ Corporate Email:** **DETECT ONLY** (Monitor, score, and log incidents; do NOT block user workflow).
2. **Shadow IT & Web Messaging (WhatsApp Web, WeTransfer, V-Share):** **SYNCHRONOUSLY BLOCK** uploads and paste.
3. **Peripheral Devices (USB Storage):** **BLOCK** file copy/writes to external drives.
4. **Mobile Phones (MTP Cable) & Bluetooth:** **BLOCK** file transfers, with operational capability to easily switch to **DETECT ONLY** as business needs evolve.
5. **Storage Server Protection:** Monitor mapped network shares without locking files or introducing latency into AutoCAD / Revit save loops.

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│                           Branch Studio Location (x4)                           │
│                                                                                 │
│   Windows Storage Server (30 TB)                35-40 Designer Laptops          │
│   ┌──────────────────────────────┐              ┌───────────────────────────┐   │
│   │  SMB Share (Z:\, Y:\, etc.)  │◄──SMB/CIFS───│  dssone-agent             │   │
│   │  - \\srv-loc1\blueprints     │              │  - Fail-Open Decision Loop│   │
│   │  - \\srv-loc1\estimates      │              │  - Checkpointed Discovery │   │
│   └──────────────────────────────┘              │  - Chrome/Edge Extension  │   │
│                                                 └─────────────┬─────────────┘   │
└───────────────────────────────────────────────────────────────┼─────────────────┘
                                                                │ mTLS (Port 8443)
                                                                ▼
                               ┌──────────────────────────────────────────────────┐
                               │           Central dssone-server Node             │
                               │  - REST API & Console (:8080)                    │
                               │  - Agent Ingest & Policy Server (:8443)          │
                               │  - Offline Patch Repository (/var/dssone/patch)  │
                               │  - PostgreSQL 16 with Forced RLS                 │
                               └──────────────────────────────────────────────────┘
```

---

## 2. Pre-Requisite Code Fixes & Infrastructure Adjustments

Before enrolling endpoints, confirm these two adjustments discovered during the codebase audit (one is already in the codebase; the other is automated by a provisioning script):

### 2.1 Patch Browser Extension: Close Drag-and-Drop Bypass
* **Status: DONE.** The bypass is already closed. `web/extension/content.js` installs a capture-phase `"drop"` listener (~line 212) whose handler holds the drop — `preventDefault` is cancellable only before the first `await` — and cancels it after inspection when the agent answers deny, so a refused file never reaches the DOM dropzone. The page is told why through the extension's helper API: `check` (ask the agent), `resolve`, and `notice`.
* **Verify:** `cd web/extension && npm test` — the drop path is covered by [web/extension/test/drop.test.js](web/extension/test/drop.test.js) (11 tests).

### 2.2 Map Network Shares to Persistent Drive Letters
* **Issue:** The Windows collector in `internal/agent/collectors/volumes_windows.go` monitors mounted drive letters `A:` through `Z:`. Unmapped UNC paths (`\\server1\share`) are not enumerated by `GetLogicalDrives()`.
* **Fix:** The provisioning script [deploy/gpo/create-storage-mapping-gpo.ps1](deploy/gpo/create-storage-mapping-gpo.ps1) automates this: it creates the GPO `DSSOne-StorageMapping` with one GPO Preference DriveMap item per share (`AlwaysReconnect`, so every logon re-establishes the mapping) covering `Z:` $\to$ `\\srv-loc1\designs`, `Y:` $\to$ `\\srv-loc2\designs`, `X:` $\to$ `\\srv-loc3\designs`, `W:` $\to$ `\\srv-loc4\designs`.
  * Run from a domain-joined admin workstation with the RSAT Group Policy module (or a domain controller). Required: `-LocationServers` (ordered, one per share; position 0 gets position 0 of `-DriveLetters`, default `@('Z','Y','X','W')`), optional `-ShareName` (default `designs`), and `-ShareUser`/`-SharePassword` when the shares are credentialed (never written as literals into GPO script text); on Windows Server 2016 add `-AsScriptPreference` to emit a hosted batch file instead (New-GPODriveMap needs GPOToolbox ≥ 2.0).
  * Still a manual AD admin step afterwards: link `DSSOne-StorageMapping` to the OU covering the studio workstations and confirm clients have the Group Policy Preferences extension (standard on Win10/11).
  * See [deploy/gpo/README.md](deploy/gpo/README.md) for the full set of provisioning scripts and the privileges each needs.

---

## 3. Central Server Deployment (`dssone-server`)

### 3.1 Environment Configuration
Create `/etc/dssone/server.env`:
```bash
# Database Configuration (PostgreSQL 16 with RLS)
# Secrets shown as placeholders — set real values via a secrets manager at deploy time.
DLP_DATABASE_URL="postgres://dlp_app:${DB_APP_PASSWORD}@127.0.0.1:5432/dlp?sslmode=disable"
DLP_SYSTEM_DATABASE_URL="postgres://dlp_system:${DB_SYSTEM_PASSWORD}@127.0.0.1:5432/dlp?sslmode=disable"

# Cryptographic Keys (32-byte base64 sealer)
DLP_CA_KEK="${DLP_CA_KEK}" # generate at deploy time: openssl rand -base64 32

# Patch Management Storage
DLP_PATCH_REPO_DIR="/var/dssone/patch-repo"
DLP_PATCH_DOWNLOAD_MODE="stream"
```

There is no environment variable for tenancy or edition: tenancy is selected
with the `-tenancy` flag on `dssone-server` (see §3.3), and the edition
(`private` vs. licensed) is derived at runtime from the tenancy plus licence
and patch configuration (see [cmd/dssone-server/main.go:532](cmd/dssone-server/main.go#L532),
`edition.Resolve`), not configured directly.

### 3.2 Initialize Database & Patch Repository
```bash
# Create local patch storage directory
sudo mkdir -p /var/dssone/patch-repo
sudo chown -R dssone:dssone /var/dssone/patch-repo

# Initialize database schema & run migrations
./bin/dssone-server -migrate
```

### 3.3 Systemd Service Definition
Create `/etc/systemd/system/dssone-server.service`:
```ini
[Unit]
Description=Dataspace One Security Platform (DLP + Patch)
After=network.target postgresql.service

[Service]
Type=simple
User=dssone
Group=dssone
EnvironmentFile=/etc/dssone/server.env
ExecStart=/usr/local/bin/dssone-server \
    -role combined \
    -tenancy single \
    -addr 0.0.0.0:8080 \
    -agent-addr 0.0.0.0:8443 \
    -agent-url https://dlp.internal.company.in:8443 \
    -console-dir /var/dssone/console/dist \
    -patch-repo-dir /var/dssone/patch-repo
Restart=always
RestartSec=5s
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```
Enable and verify:
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now dssone-server
curl -fsS http://127.0.0.1:8080/readyz
# Output: HTTP 200 OK
```

---

## 4. Policy Configuration & Distribution

Deploy the 4 core policies to enforce the organization's requirements.

### 4.1 Policy Definitions (`policies.json`)

The authoritative, schema-validated source for these four rules is
[deploy/examples/policies.json](deploy/examples/policies.json), guarded by
[deploy/policies_test.go](deploy/policies_test.go) (it must decode into
`[]policy.Policy` and name only closed-vocabulary values). Keep the copy below
in sync with that file when you change it.

```json
[
  {
    "name": "DLP-POL-01-Email-OneDrive-DetectOnly",
    "enabled": true,
    "severity": "low",
    "order": 100,
    "match": {
      "all": [
        { "channel": ["email", "browser_upload"] },
        {
          "destination": {
            "domains": [
              "outlook.office.com",
              "outlook.office365.com",
              "*.protection.outlook.com",
              "mail.google.com"
            ]
          }
        }
      ]
    },
    "action": {
      "verdict": "log",
      "create_incident": true,
      "notify_user": false,
      "capture_evidence": "redacted"
    }
  },
  {
    "name": "DLP-POL-02-Block-Web-ShadowIT",
    "enabled": true,
    "severity": "high",
    "order": 20,
    "match": {
      "all": [
        { "channel": ["browser_upload"] },
        {
          "destination": {
            "domains": [
              "*.whatsapp.com",
              "web.whatsapp.com",
              "*.wetransfer.com",
              "*.vshare.com",
              "transfer.sh",
              "*.mega.nz",
              "*.dropbox.com"
            ]
          }
        }
      ]
    },
    "action": {
      "verdict": "block",
      "create_incident": true,
      "notify_user": true,
      "message": "Security Alert: Uploading blueprints or company files to unauthorized services is blocked.",
      "capture_evidence": "redacted"
    }
  },
  {
    "name": "DLP-POL-03-Block-USB-Writes",
    "enabled": true,
    "severity": "critical",
    "order": 10,
    "match": {
      "all": [
        { "channel": ["usb"] },
        { "destination": { "kinds": ["removable"] } },
        { "operation": ["file_copy", "create", "modify"] }
      ]
    },
    "action": {
      "verdict": "block",
      "create_incident": true,
      "notify_user": true,
      "message": "Security Alert: Copying project files to external USB storage is prohibited.",
      "capture_evidence": "none"
    }
  },
  {
    "name": "DLP-POL-04-Block-Phone-Bluetooth",
    "enabled": true,
    "severity": "high",
    "order": 15,
    "match": {
      "any": [
        {
          "application": {
            "processes": [
              "fsquirt.exe",
              "PhoneExperienceHost.exe",
              "YourPhone.exe",
              "WhatsApp.exe",
              "Telegram.exe"
            ]
          }
        }
      ]
    },
    "action": {
      "verdict": "block",
      "create_incident": true,
      "notify_user": true,
      "message": "Transferring blueprints or documents to mobile phones or Bluetooth is blocked.",
      "capture_evidence": "redacted"
    }
  }
]
```

### 4.2 Compile & Sign Policy Bundle — via the Console (REST)

Policies are created and bundles are published through the console's REST API;
there is no `dssonectl policy import` / `dssonectl bundle compile` subcommand.
`dssonectl` is an offline tool (subcommands: `scan`, `accuracy`, `version`,
`content`, `license`, `label`, `sanitize`, `patch`, `detectors`) and takes no
URL or token flags at all — the `DSSONE_URL` / `DSSONE_TOKEN` environment
variables do not exist.

The authoritative paths are:

* Create each policy: `POST /api/v1/policies` — the console's **/policies**
  page exposes this (see [internal/server/api/server.go:509](internal/server/api/server.go#L509)).
* Compile & sign & publish the bundle: `POST /api/v1/bundles/publish` — the
  **/bundles** page's **"Compile & Publish"** button (see
  [internal/server/api/server.go:462](internal/server/api/server.go#L462)).

Operator procedure:

1. Generate an admin API key in the console (session management and API keys
   are created there; API-key endpoints live under `/api/v1/api-keys`).
2. For each rule in [deploy/examples/policies.json](deploy/examples/policies.json),
   open **/policies** in the console and create the policy (or
   `curl -X POST -H "Authorization: Bearer <API_KEY>" http://127.0.0.1:8080/api/v1/policies
   -d @policies.json` — adjust the body to one policy object per call).
3. Navigate to **/bundles** and click **Compile & Publish New Bundle**. All
   endpoints pick up the signed bundle on their next policy long-poll (each
   agent long-polls for new bundles; the 60-second heartbeat carries health
   and metrics, not bundle delivery).

Follow-up work: a `dssonectl policy`/`bundle` subcommand (or a bulk-import
endpoint) would make this scriptable; it does not exist yet — add it to the
roadmap rather than depending on it.

---

## 5. Active Directory Group Policy (GPO) Setup

To bridge user-mode M1 endpoint execution with physical hardware security.
The four provisioning scripts this section (and §2.2 / §6) rely on —
`create-storage-mapping-gpo.ps1`, `create-hardware-guard-gpo.ps1`,
`create-extension-deploy-gpo.ps1`, and `deploy-endpoints.ps1` — plus the
AD privileges each one needs, are catalogued in
[deploy/gpo/README.md](deploy/gpo/README.md).

### 5.1 Enforce Hardware Storage Write Blocks
The provisioning script [deploy/gpo/create-hardware-guard-gpo.ps1](deploy/gpo/create-hardware-guard-gpo.ps1)
automates this: it creates the GPO `DSSOne-HardwareGuard` with registry
preference items under `HKLM\SYSTEM\CurrentControlSet\Control\DevicePolicies`:

* **Removable Disks: Deny write access** (`DenyWriteRemovableStorage = 3`,
  default) — blocks USB thumb drives and external HDDs from being written to
  while allowing read access for reference materials.
* **WPD Devices: Deny write access** (`DenyWPDAccess = 3`, default) — blocks
  Android and iPhone MTP USB cable file copying.
* CD/DVD auto-run off (`AutoRun = 0`), matching the OS default, written out so
  the GPO says it explicitly.

Run it from a domain-joined admin workstation with the RSAT Group Policy
module (or a domain controller); on Windows Server 2016 use
`-AsRegItem -OutputRegFile <path>` to emit a `.reg` to import as a GPO
registry preference item by hand (see [deploy/gpo/README.md](deploy/gpo/README.md)
for parameters and AD privileges). Link the GPO to the studio OUs afterwards.
(The `Administrative Templates \ System \ Removable Storage Access` GUI node
named in older references has no shipped ADMX on Win10/11 — the registry
values above are what the GUI edits anyway.)

### 5.2 Force-Deploy Browser Extension
The provisioning script [deploy/gpo/create-extension-deploy-gpo.ps1](deploy/gpo/create-extension-deploy-gpo.ps1)
creates the GPO `DSSOne-ExtensionDeploy` with everything in one pass:

1. **Chrome + Edge force-install** — `ExtensionInstallForcelist` REG_SZ values
   under `HKLM\SOFTWARE\Policies\Google\Chrome` and
   `HKLM\SOFTWARE\Policies\Microsoft\Edge`, formatted
   `<EXTENSION_ID>;https://dlp.internal.company.in/extension/update.xml`
   (script parameters: `-ExtensionId`, `-UpdateXmlUrl`).
2. **Native messaging host registration** via GPO registry preferences:
   * Key: `HKLM\SOFTWARE\Google\Chrome\NativeMessagingHosts\com.dataspace.dlp`
     (and the `Microsoft\Edge` equivalent)
   * Default (REG_SZ) value: the manifest file
     `C:\Program Files\Dataspace One\com.dataspace.dlp.json` — a copy of the
     repo's [web/extension/native-host-manifest.json](web/extension/native-host-manifest.json)
     (host name `com.dataspace.dlp`) with `allowed_origins` filled in with the
     real extension ID.
   * The manifest's `path` field points at
     `C:\Program Files\Dataspace One\dssone-browser-host.exe` — the browser
     launches that executable; the JSON file the registry value points at is
     just the manifest document describing it.
3. **Update URL** — the value the extension-update infrastructure serves; the
   GPO value is only the URL the browser polls.

Run from a domain-joined admin workstation with the RSAT Group Policy module
(or a domain controller); on older GPOToolbox use the script's `.reg`
fallback. After linking, verify on a test machine: `chrome://policy` should
show `ExtensionInstallForcelist`, and `gpupdate /force`.

> Known packaging gap: the MSI component
> [deploy/msi/dataspace-dlp-agent.wxs:104](deploy/msi/dataspace-dlp-agent.wxs#L104)
> ships only `dssone-browser-host.exe` — it does **not** ship the manifest
> `com.dataspace.dlp.json`. The registry value must point at that JSON
> manifest (whose `path` field names the `.exe` the browser launches), so the
> GPO key is inert until an operator places a manifest — a copy of
> [web/extension/native-host-manifest.json](web/extension/native-host-manifest.json)
> with `allowed_origins` filled in with the real extension ID — under
> `C:\Program Files\Dataspace One\`. Adding the JSON to the .wxs is follow-up
> packaging work; script parameters and AD privileges for the whole set are
> catalogued in [deploy/gpo/README.md](deploy/gpo/README.md).

---

## 6. Mass-Deployment to 150 Windows Endpoints

### 6.1 Silent MSI Deployment Command
The build output of [scripts/build-msi.sh](scripts/build-msi.sh) is
`DataspaceOneAgent.msi` (built from
[deploy/msi/dataspace-dlp-agent.wxs](deploy/msi/dataspace-dlp-agent.wxs)).
Fleet-wide rollout is automated by
[deploy/gpo/deploy-endpoints.ps1](deploy/gpo/deploy-endpoints.ps1)
(see [deploy/gpo/README.md](deploy/gpo/README.md) for its parameters and the
privileges it needs): it takes a
machine list CSV and either psexec's `msiexec` + the health check to each box
as SYSTEM (`-Transport Psexec`, the default) or runs it over WinRM
(`-Transport Winrm`), writing a per-machine report; the token comes from
`-EnrollmentToken` or `DLP_ENROLLMENT_TOKEN` and is **not** written to the
installer log (`TOKEN` is in the MSI's `MsiHiddenProperties`). For single
machines, or via GPO Startup Script / MECM / Intune, the msiexec line is:

```cmd
msiexec /i "\\srv-loc1\deploy\DataspaceOneAgent.msi" ^
    SERVER="https://dlp.internal.company.in:8443" ^
    TOKEN="<ENROLLMENT_TOKEN>" ^
    /qn /norestart /l*v "C:\Windows\Temp\dssone-install.log"
```

The MSI public properties are `SERVER` and `TOKEN`
([deploy/msi/dataspace-dlp-agent.wxs:43-44,70-71](deploy/msi/dataspace-dlp-agent.wxs#L43))
— **not** `SERVER_URL` / `ENROLLMENT_TOKEN`. With the wrong property names the
deferred custom action runs with empty flags and the agent refuses with
`install: -server and -token are required` (the agent itself takes
`-server` / `-token`, or the `DLP_ENROLLMENT_TOKEN` environment variable).
`TOKEN` is hidden from the installer log; `SERVER` is not.

### 6.2 Post-Install Health Check on Endpoint
Open administrative command prompt:
```cmd
"C:\Program Files\Dataspace One\dssone-agent.exe" status
```
`status` prints exactly six fields and nothing else
([cmd/dssone-agent/main.go:266-273](cmd/dssone-agent/main.go#L266)); a machine
that was never enrolled prints the single line `not enrolled`:
```text
device_id:   d8f1e2a0-4b3c-4d5e-8f9a-1b2c3d4e5f6a
machine_id:  IN-STU1-LT042
enrolled_at: 2026-11-13 14:22:10 IST
data_dir:    C:\ProgramData\Dataspace\DLP
pinned_key:  true
patch_keys:  1
```

`C:\ProgramData\Dataspace\DLP` is the agent's default data directory
([internal/agent/config/config.go:323-328](internal/agent/config/config.go#L323));
`C:\Program Files\Dataspace One` is only the MSI install folder. A machine
whose `dssone-agent status` still says `not enrolled` while the service is
running means the enroll step failed (usually a bad `SERVER=` or `TOKEN=`);
re-run the msiexec line from §6.1 with corrected properties — the install is
re-runnable on purpose. `deploy/gpo/deploy-endpoints.ps1` performs this same
check fleet-wide and reports per machine.

---

## 7. Operational Runbooks

### Runbook A: How to Switch Mobile Phone Sharing from "Block" to "Detect Only"

When executive approval is granted to allow on-site designers to transfer photos/drawings to smartphones:

1. **Step 1: Update Policy in Admin Console**
   * Log into Console $\to$ Navigate to `/policies`.
   * Open `DLP-POL-04-Block-Phone-Bluetooth`.
   * Change **Verdict** from **`Block`** to **`Log only`**.
   * Leave `Create Incident: true` and `Capture Evidence: Redacted`.
   * Click **Save Policy**.
2. **Step 2: Re-publish Bundle**
   * Navigate to `/bundles` $\to$ Click **Compile & Publish New Bundle**.
   * All 150 endpoints pick up the change on their next policy long-poll (agents long-poll for new bundles; the 60-second heartbeat is for health and metrics, not bundle delivery).
3. **Step 3: Update Active Directory GPO**
   * Open `gpmc.msc` $\to$ Go to `Removable Storage Access` (or re-run
     [deploy/gpo/create-hardware-guard-gpo.ps1](deploy/gpo/create-hardware-guard-gpo.ps1)
     with `-WpdDevicesPolicy 0`, which sets `DenyWPDAccess = 0` = allow
     read/write).
   * Force client refresh: `gpupdate /force`.
4. **Outcome:** Mobile file copies are now permitted; every transfer is logged in `/incidents` with user, device, and file details for DPDP audit compliance.

---

### Runbook B: Large CAD File Save Latency / Fail-Open Verification

If designers report AutoCAD, Revit, or SketchUp freezes when saving 500 MB+ models to `Z:\`:

1. **Check Timeout Counter:**
   * There is **no** server-side `dlp_decisions_timeout_total` metric. Decision
     timeouts are an **agent-side** counter: the verdict server's
     `Stats.Timeouts` ([internal/agent/verdict/server.go:71](internal/agent/verdict/server.go#L71)),
     reported on each agent heartbeat as `verdict_timeouts`
     ([internal/protocol/event.go:218](internal/protocol/event.go#L218),
     `Health.VerdictTimeout`).
   * Inspect an individual endpoint's status output / heartbeat events, or the
     console's **Rollout** page, which tiles `verdict_timeouts` per device.
   * Note on `/metrics`: the server's Prometheus endpoint (metrics are all
     `dssone_*`, see [internal/server/metrics/http.go](internal/server/metrics/http.go))
     is served **only when `-metrics-addr` is set** — it is disabled by
     default, so `http://127.0.0.1:8080/metrics` will 404 on a stock install.
2. **Behavior Confirmation:**
   * Dataspace One is hard-coded to **fail open at 2.0 seconds** for large
     files: `Budget = 2 * time.Second` (agent fail-open budget) sits under
     `ShimDeadline = 5 * time.Second` (the kernel-enforced ceiling), both in
     [internal/agent/verdict/server.go:31-32](internal/agent/verdict/server.go#L31).
     The agent answers "allow" early on purpose so the timeout is a recorded,
     incident-visible decision rather than a silent kernel trace.
   * The save will **never be blocked** by a DLP timeout.
3. **Tune Noise Filters:**
   * If temp files are churned during 3D rendering, check
     `isNoise` ([internal/agent/collectors/collectors.go:126](internal/agent/collectors/collectors.go#L126)).
     It is **hard-coded** — there is **no** `IgnorePatterns` key in
     `config.json` or anywhere else in the agent. `.tmp` / `.temp` and
     `.crdownload` / `.part` / `.lock` are already filtered; **`.ac$` and
     `.bak` are not**.
   * The correct fix is a code change to `isNoise` (or a new, explicit
     config knob) — mark it as follow-up work; it is not a config edit.

---

### Runbook C: Incident Triage & Indian DPDP Act Compliance

When an alert is flagged in `/incidents`:

1. **Investigate Without Privacy Violation:**
   * Junior analysts review incidents with masked evidence (`XXXX-XXXX-1234` for PAN/Aadhaar).
   * Unredacted evidence is never stored in the database ([internal/agent/decision/evidence.go line 34](internal/agent/decision/evidence.go#L34)).
2. **Resolution Workflow:**
   * Assign incident to reviewer (`POST /api/v1/incidents/{id}/assign`).
   * Close with a `resolution` of `true_positive`, `false_positive`, or
     `accepted_risk` (`POST /api/v1/incidents/{id}/resolve` — the console's
     **Incidents** page posts this for you).
   * Every triage action appends a SHA-256 hash-chained entry to the immutable audit log (`/audit`).
