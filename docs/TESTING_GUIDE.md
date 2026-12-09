# Testing guide: what was built on `docs/dss-patcher`, and how to check it

Each section says where the feature is, what to do, what you should see, and
the automated tests that cover it. Commands assume the repository root.

## 0. Before you start

**Database for automated tests** (Postgres from `deploy/docker-compose.yml` on
port 5433). Keep memory low: one package at a time.

```bash
make db-up
```

```bash
export GOFLAGS=-p=1 GOMAXPROCS=2 GOMEMLIMIT=1000MiB
export DLP_TEST_DATABASE_URL="postgres://postgres:<password>@127.0.0.1:5433/<a test database>?sslmode=disable"
```

Console tests, one worker:

```bash
cd web/console && NODE_OPTIONS=--max-old-space-size=1024 npx vitest run --maxWorkers=1
```

**A workspace that can enrol devices.** A workspace waiting for a plan
refuses new enrolment tokens ("Enrollment is paused while the account is
waiting for a plan"). Give it a plan with the platform token:

```bash
curl -X PUT https://<server>/api/v1/platform/tenants/<slug>/plan -H "X-Platform-Token: $DLP_PLATFORM_ADMIN_TOKEN" -H "Content-Type: application/json" -d '{"plan":"team","cycle":"monthly","seat_limit":100,"reason":"testing"}'
```

**Windows install** (run as administrator, with a token from Devices → Add):

```bash
msiexec /i DataspaceOneAgent-x64.msi TOKEN=dsone1.<code>
```

Without a token the installer now stops with a plain message instead of
error 1722, and the agent writes the reason to
`C:\ProgramData\DSSONE\install-error.txt` and the Application event
log. If the console cannot create a token it now says why ("Not copied:
…") instead of "Copy failed". The MSI changes need a rebuild with WiX and a
real Windows run; they were not run here.

Servers running an older build need a redeploy for everything below.

## 1. Clone- and VDI-safe identity (PRD 32)

- Enrol a VM, clone it, start the clone.
- Expect: the clone gets a new device and is flagged as a clone; the
  original keeps its identity. Golden images: see `docs/deploy/golden-images-vdi.md`.
- Tests: `go test ./internal/server/agentapi/ -run Clone`.

## 2. Unmanaged device discovery (PRD 33)

**Where:** Devices → Coverage.

- **CSV import:** upload a CSV with a `hostname` column. Machines without
  the agent appear under "Machines without the agent". Mark one deploying,
  undo, dismiss.
- **Directory and cloud sources (new card):** connect Entra ID, Azure, AWS,
  GCP or Active Directory (LDAP). For LDAP use `ldaps://` or `ldap://` with
  StartTLS ticked; a read-only bind account. Tick "Also sync groups" to
  bring directory groups into policy scoping. Press **Read now**: expect
  "Read N machines, M new without the agent, G groups".
  Read-only permissions per source: `docs/deploy/unmanaged-discovery.md`.
- **Network discovery (new card):** choose a device, "Observe from this
  device". Within six hours (or after an agent restart) machines in its
  ARP/neighbour table that have no agent appear with source "network".
  Broadcast, multicast and enrolled addresses are left out.
- Tests: `go test ./internal/server/discovery/... -run LDAP`, `go test ./internal/agent/collectors/ -run Neighbor`,
  `go test ./internal/server/api/ -run 'Discovery|NetworkObserver'`,
  console `src/components/DiscoverySourcesCard.test.tsx`.

## 3. Partners (MSSP, PRD 45)

**Where:** a partner workspace (platform marks it partner) → Partner
customers; a customer workspace → Settings → Partner access.

1. Customer: create a link code. Partner: redeem it. Or the partner
   provisions a new customer.
2. Partner staff: set role (admin, analyst, read-only) and all or selected
   customers. Open a customer: the session acts inside it, capped at the
   customer's allowed role; Members shows the partner user as "Through partner".
3. Try as a partner user to invite someone, create an API key or change
   Security controls: refused.
4. Customer revokes the partner: the partner's next request in that
   workspace is refused.
- Customer audit log shows every partner act.
- Tests: `go test ./internal/server/api/ -run Partner`, `go test ./internal/server/store/ -run Partner`.

### Templates

- Partner: New template (Policies or Response playbooks), publish a version
  from a file (Policies → Export, or a `dssone.playbooks/v1` file), choose
  which fields customers may set.
- Customer: Policies shows "Templates from your partners" → Review →
  Preview → Adopt. Only allowed fields are editable. Publish a newer version
  that drops a policy: on adopting it, the dropped policy stays, turned off.
- Playbooks: steps with webhooks or assignments are refused; routes match
  by kind, destinations by name.
- Tests: `go test ./internal/server/api/ -run Template`, console `OfferedTemplates.test.tsx`.

### Branding and metering

- Partner: Branding (name, support email, https page, phone, PNG/JPEG logo
  up to 64 KB). Customer: a "Managed by" banner with those details.
- Partner: Usage, pick a month, Download CSV. Readings are hourly, keeping
  each day's peak.
- Tests: `go test ./internal/server/api/ -run TestPartnerBrandingAndMetering`, console `ManagedByBanner.test.tsx`.

## 4. Customer organisations (new)

**Where:** Settings → Organisation.

1. As owner, create an organisation.
2. Sign in with an emailed code (needed to prove you own other workspaces),
   then add another workspace you own.
3. Open the page from a workspace where you are not a member of the other:
   the other is listed with "not a member" and no figures.
4. A partner's customer list shows the organisation under each workspace.
5. Take a workspace out; taking out the last removes the organisation.
- Tests: `go test ./internal/server/api/ -run Organization`, console `OrganizationPage.test.tsx`.

## 5. Dead-letter store

**Where:** Settings → Dead letters.

- Send an event the server refuses (for example an unknown channel through
  the agent API). It appears with its reason; replay it after fixing, or
  drop it. Kept 30 days, at most 10,000 per workspace.
- Tests: `go test ./internal/server/ingest/ -run TestRefusedEventsAreKeptAndReplayable`.

## 6. Percentage rollout

**Where:** Settings → Ring sizes.

- Set canary/early/broad percentages (each above the last, broad under 100).
  The response says how many devices moved; pinned devices never move.
- Tests: `go test ./internal/server/store/ -run Ring`.

## 7. Quarantine action (new)

1. Make a policy whose verdict is **quarantine** in enforce mode on a Linux
   device (fanotify enforcement, agent as root).
2. Copy a matching file. Expect: the copy is blocked; the file is gone from
   its folder and `<name>.quarantined.txt` explains why, with a reference.
   The encrypted copy is under the agent data directory in `quarantine/`.
3. In Events, open the event: "Quarantine" shows the vault id with
   **Release** and **Delete** (owners and admins; a reason is required).
4. Release: at the device's next check-in the file returns with its
   permissions, unless a file now exists at that path (then nothing is
   overwritten and the command reports why).
- Files over 64 MB are still blocked but not moved; the event says so.
- Tests: `go test ./internal/agent/quarantine/ ./internal/agent/ -run Quarantine`,
  `go test ./internal/server/api/ -run Quarantine`, console `QuarantineControls.test.tsx`.

## 8. Linux patching (new)

- **Inventory:** on Alpine (apk), Arch (pacman), and with snaps or
  flatpaks installed, the device inventory lists them (snaps and flatpaks as
  their own kinds).
- **Install:** import an `.apk` or `.pkg.tar.zst` into the internal
  repository (kind inferred from the name), approve and deploy as for deb/rpm.
  Verification reads the package list back.
- **Repository updates:** Patches → Library shows "Updates the machines'
  repositories offer": package, manager (apt, dnf, yum, zypper, apk, pacman),
  installed and offered version, machine count, and whether the internal
  repository already has it. Read from each host's cache; run
  `apt update` (or the distribution's equivalent) on a test host first.
  Nothing installs from a host's live repositories.
- Tests: `go test ./internal/agent/patch/ -run 'RepoUpdate|LinuxInventory'`,
  `go test ./internal/server/patch/ -run RepoUpdates`, console `RepoUpdates.test.tsx`.

## 9. App control (new)

1. Settings → Security controls → App control: switch on, mode **Audit**.
2. Settings → App control: add a rule, e.g. file name `nc`, or a SHA-256, or
   a path such as `/opt/games/*`.
3. On a Linux device (agent as root), run the program. Audit: it runs, and an
   event appears in Events on channel **app launch** with verdict log.
4. Switch the mode to **Enforce**: within the ops refresh the program is
   refused ("Operation not permitted") and the event says block.
5. Remove all rules or switch it off: the exec hook is removed.
- Windows and macOS: the program starts and is terminated within about a
  second (event detail "terminated after launch"). With Security controls,
  Windows policy set to Automatic, Settings → App control → Enforcement by
  device shows the AppLocker or WDAC policy state and the rules it could not
  carry; on Windows, Event Viewer → AppLocker (or CodeIntegrity) logs what
  the policy audits.
6. Learning: set the mode to **Learning**, use the device for a while, then
   Settings → App control → Learning results lists every program run, with
   "Allow publisher" / "Allow this file". Set the list to **Allow list**, then
   Audit, then Enforce.
7. Local administrators: add a user to sudo (Linux), admin (macOS) or
   Administrators (Windows); within 15 minutes the change shows under Local
   administrators. Run a program from ~/Downloads: it shows under Privileged
   and portable, with "Allow for a day" for a blocked one.
- Real enforcement test (needs root):

```bash
sudo -E go test -run TestLiveExecGate ./internal/agent/appcontrol/
```

- Other tests: `go test ./internal/agent/appcontrol/ ./internal/agent/ -run 'Matcher|AppLaunch|Mountinfo'`,
  `go test ./internal/server/api/ -run AppControl`, `go test ./internal/server/agentapi/ -run AppControl`,
  console `AppControl.test.tsx`.

## 10. Evidence sealed at rest (new)

- On a server with a key encryption key, trigger a policy that captures
  evidence. In Postgres, `select substring(evidence for 7) from events order by
  received_at desc limit 1` reads `dssev1:`; the masked values are not in the
  row. The event's evidence still opens in the console for someone with the
  evidence grant (and each read is audited).
- If sealing fails the evidence is dropped, never stored in the clear; the
  `dssone_events_total{outcome="evidence_seal_failed"}` metric counts it.
- Older rows (before this change) still open as before.
- Tests: `go test ./internal/server/ingest/ -run TestEvidenceIsSealed`,
  `go test ./internal/server/api/ -run TestSealedEvidence`.

## 11. KEV catalogue from CISA (new)

**Where:** Patches → Automation → Known exploited vulnerabilities.

- **Fetch from CISA**: the server downloads the catalogue from cisa.gov over
  verified TLS. The card then says "fetched from cisa.gov by …". Air-gapped
  servers keep using **Import** with the file.
- Upload a catalogue less than half the size of the current one: refused as
  truncated or altered. Add `?force=1` to the API call to accept it anyway.
- Tests: `go test ./internal/server/patch/ -run TestKEVFetch`.

## 12. Security scans and the performance gate (new)

- `.github/workflows/security.yml`: gosec and Semgrep on every change
  (gosec blocks; Semgrep is report-only; SARIF reports are build artifacts), and an OWASP ZAP
  baseline scan of staging when the repository variable `STAGING_URL` is set.
- Agent performance gate (Rule 21), its own CI step:

```bash
go test -count=1 -run TestAgentDecisionBudget -v ./internal/agent/decision/
```

  Expect a line like "120 decisions: p95 … , 2.9 MB/s, heap growth …". It
  fails below 1.5 MB/s, above 600 ms p95, or when the heap keeps content.
  Detector search was made about 2.6 times faster for this: a literal every
  match must contain is checked before a regex runs, and detectors search on
  two cores for inputs of 64 KB and more. Detection results are unchanged
  (corpus and accuracy tests).

## 13. Install the agent over SSH (new)

Self-hosted only: start the server with `-agent-push`. Linux, or Windows
through its built-in OpenSSH server (choose Windows in the card; the account
must be in Administrators). The Windows script has not yet run on Windows:
try it on a test machine first.

1. Devices → Coverage → **Install the agent over SSH**. Enter a Linux
   machine's address, press **Check host key**, and compare the fingerprint
   with `ssh-keyscan -t ed25519 <host> | ssh-keygen -lf -`.
2. Tick that it matches, enter root (or a passwordless-sudo account) and its
   password or key, a reason, and install. Expect "Installed" and the
   machine under Devices after its first check-in.
3. Try `127.0.0.1` or `169.254.169.254`: refused. Change the machine's host
   key and push again: refused before any credential is sent.
4. The audit log shows `device.push` with host, account name, key and result,
   never the password.
- Tests: `go test ./internal/server/agentpush/`, `go test ./internal/server/api/ -run TestAgentPush`,
  console `PushAgentCard.test.tsx`.

## 14. Faster detection and the gosec gate (new)

- Detection on large inputs runs only where a match could be (windowed
  matching in three modes; 34 of 35 detectors): the budget gate reports
  about 6.6 MB/s. A randomised test proves
  windowed and whole-text results identical:
  `go test ./internal/detection/ -run TestWindowedMatchingEqualsWholeText`.
- gosec in CI fails on any new medium-severity, high-confidence finding.
  Locally:

```bash
gosec -quiet -severity medium -confidence high -exclude=G304 -exclude-dir=e2e -exclude-dir=pilot ./...
```

## 15. Hostile PDFs (new)

- A PDF image whose width or height is above 65,536 is skipped, not
  decoded; a ToUnicode CMap stops at 131,072 entries.
- Tests: `go test ./internal/extract/ -run 'CMapEntriesAreBounded|HugeImageSides'`.

## 16. Encrypt verdict (new)

1. Policies → a rule with the action **Encrypt**, in enforce mode, matching
   files on removable media, on a Linux device (agent as root).
2. Put a matching file on a USB stick and open it: the open is stopped, and
   the file is replaced by `name.dssenc`. The event shows "Encrypted: left
   as …".
3. On any Linux device of the same workspace: `dssone-agent open
   /media/usb/name.dssenc` writes `name` back beside it. On a machine
   without the agent, or another workspace's, it does not open.
   Double-clicking the `.dssenc` in the file manager does the same and opens
   the result; a second double-click writes `name (2)`.
   On Windows (MSI install): copy the `.dssenc` over and double-click it, or
   run `"C:\Program Files\Dataspace One\dssone-agent.exe" open name.dssenc`.
   The event names the Windows account. Not yet run on real Windows.
4. Settings → File encryption: an owner uploads the `.dssenc`, confirms with
   the second factor, gives a reason, and downloads the original; the audit
   log shows `file.decrypt`. Rotate the key; older files still open.
- Tests: `go test ./internal/filecrypt/`, `go test ./internal/agent/ -run TestEncryptInPlace`,
  `go test ./internal/server/agentapi/ -run FileKeys`, `go test ./internal/server/api/ -run TestOwnerRecovers`,
  console `FileEncryption.test.tsx`.

## 16b. Bluetooth, messaging apps and screenshots on Linux (new)

1. A Block policy in enforce mode on a detector, with channels **Bluetooth**
   and **Messaging apps**; the agent runs as root. Within a minute the agent
   log says "app channel gate active".
2. Attach a matching file in Slack (or Teams, Telegram, Signal): the app
   reports it cannot read the file, and the console shows a `messaging`
   event with Slack as the destination. A file without matches attaches
   normally.
3. Send a matching file to a phone with the GNOME or blueman Bluetooth
   dialog: the transfer fails and a `bluetooth` event is recorded.
4. A policy on **Screenshot** (Block): take a screenshot of a document
   showing matching text (Tesseract must be installed). The saved image moves
   to the quarantine vault, with a note left in its place; the event shows it.
5. Remove the channels from the policy: within a minute the gate lifts.
- Tests: `go test ./internal/agent/verdict/ -run 'Sender|Documents|Prefilter|Screenshots|HomesAndMounts'`,
  `go test ./internal/agent/ -run 'TestAMessagingPolicy|BlockedScreenshot'` (with a database).
  The kernel halves have not been run as root.

## 16c. Patch relays (new)

1. Patching → Windows and network: make a device at a branch site a relay
   (port 8743), with Gateway on. Open the port in that device's firewall.
   Within a few minutes the table shows the address it serves at.
2. Deploy a package to the site's other devices: their logs show the download
   from the relay, and the server streams the package once (to the relay).
3. Unplug a site device from the internet but not the LAN: it still installs,
   through the gateway.
4. Remove the relay: its cache folder is deleted and devices go back to the
   server.
5. Turn on device-to-device sharing for the site instead. Deploy to ten
   devices there: after the first downloads, the others fetch from
   neighbours (their logs name a peer). Turn it off: the port closes.
- Tests: `go test ./internal/agent/patch/ -run 'Relay|Gateway|Evicts|PrefersTheSiteRelay'`,
  `go test ./internal/server/patch/ -run TestRelaysAreOffered` (with a database).
  Not yet run between real machines.

## 16d. Double-click installers (new)

1. Devices → Add devices → One device → Windows → Download installer. The
   file is `DSSOneSetup.exe`. On a Windows PC, double-click it, approve the
   administrator prompt and confirm. Windows Installer's progress bar runs,
   then "DSS ONE is installed". The device appears in the chosen group.
2. Rename the file and run it on another PC (a new code): it still enrols,
   because the code is inside it.
3. macOS: download the .dmg, open it, open the package, and enter the admin
   password. The Mac enrols into the group. Linux: download the .deb, open it
   in the software centre and install. The machine enrols.
   `/usr/share/dssone-agent/enrolment-code` is empty afterwards.
4. Rename a downloaded .dmg or .rpm and copy it through a file share, then
   install it. A window asks for the organisation link: paste the link and the
   machine enrols. On Linux, cancel instead: at the next sign-in "Connect to
   your organisation" opens and does the same, after the admin password.
   The agent's folder is `C:\ProgramData\DSSONE`, `/Library/Application
   Support/DSSONE` or `/var/lib/dssone`, with downloaded patches in
   `Patches`. An upgraded machine's old folder has moved there.
5. "Copy download link", then open the link on another computer: same result.
   Revoke the code and try again: the install says it could not enrol.
- Tests: `go test ./internal/installtag/` (including a real `dpkg-deb`), and
  `go test ./internal/server/api/ -run TestPersonalDownloads`. Not yet run on
  Windows or a Mac.

## 16e. Clipboard blocking on Linux and macOS (new)

1. Install the package and sign out and in. `dssone-agent session` runs as
   you (Linux: from `/etc/xdg/autostart`, and xclip or wl-clipboard
   installed; macOS: the LaunchAgent `com.dataspace.dssone.session`).
2. With a Block policy on a detector, copy matching text in a text editor.
   Within about a second the clipboard is empty, a notification says why,
   and the console shows a clipboard event under your account.
3. Ordinary text stays. On GNOME on Wayland, no window flickers while the
   helper runs.
4. Copy matching text inside the ChatGPT or Claude desktop app: the event is
   an AI prompt, not a clipboard copy (X11, XWayland, macOS).
5. End `dssone-agent session` (Activity Monitor, or `pkill` as yourself):
   within about a minute it runs again, and the device shows a "Clipboard
   helper not running" tamper report naming your account.
- Tests: `go test ./internal/sessionhelper/`, and
  `go test ./internal/agent/ -run TestTheSessionSocketBlocks` (a real socket
  with the kernel naming the caller; needs a database).

## 16a. Clipboard blocking on Windows (new)

1. Install with the MSI as an administrator, then sign out and back in.
   Task Manager shows `dssone-session.exe` running as you, and
   `%LOCALAPPDATA%\Dataspace\DLP\session.log` says it is watching.
2. With a Block policy on a detector in enforce mode, copy matching text in
   Notepad. Within a second the clipboard is empty, a "Copy blocked by
   DSS ONE" dialog shows the policy's message, and the console shows a
   clipboard event under your Windows account (`DOMAIN\user`).
3. Copy ordinary text: nothing happens. Copy matching text, then something
   else at once: the newer copy stays.
4. Stop the agent service and copy matching text: nothing is blocked. Start
   it again; within 5 seconds blocking resumes.
5. Install while signed in, without signing out: within a minute
   `dssone-session.exe` runs in your session, started by the service.
6. End `dssone-session.exe` in Task Manager: within about a minute it is
   running again, and the device shows a "Clipboard helper not running"
   tamper report naming your account. Signing out reports nothing.
- Tests: `go test ./internal/sessionhelper/ ./internal/sessionipc/`, and
  `go test ./internal/agent/ -run TestSessionClipboard` (with a database).
  Not yet run on real Windows.

## 17. Threat model

`docs/THREAT_MODEL.md` (PRD 52). Review it when adding a component,
integration, signed document, agent command or table.

## Still not testable here

- Windows and macOS blocking (minifilter and Endpoint Security shim not
  built or signed), so quarantine and app control act on Linux only.
- The MSI changes (need WiX and Windows).
- The encrypt verdict acts on files on Linux only; elsewhere it blocks.
- Semgrep findings are not triaged yet, so it does not block.
- Installing from a host's live repositories (by design, see section 8).
