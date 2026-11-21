# Windows lab plan

> **PLAN ONLY -- NOTHING HERE HAS BEEN EXECUTED.** Written without a Windows test machine.
> Every expected result is a hypothesis. The linked script functions in
> [scripts/windows/Smoke-Windows.ps1](scripts/windows/Smoke-Windows.ps1) have never been run.

Hosts: Windows 10 22H2 and Windows 11 23H2/24H2, domain-joined and standalone, plus one
physical Windows 11 machine (see [README.md](README.md#lab-topology)). Run every case on every
host unless the case says otherwise. Record results with [RESULTS_TEMPLATE.md](RESULTS_TEMPLATE.md).

**Enforcement on Windows in Stage 5 is detect-only.** The kernel minifilter and WFP callout
that would apply a block do not exist in working form (`deploy/shims/windows` is
scaffolding; see [../ENFORCEMENT_SHIMS.md](../ENFORCEMENT_SHIMS.md) and
[../adr/0016-enforcement-shim-scope.md](../adr/0016-enforcement-shim-scope.md)). Every
enforce-mode expectation below is therefore stated as **"expected: detect-only until the
minifilter is built and signed"**: the decision loop records a `block` verdict and the
console shows it, but the operation still completes. A case that observes the operation
actually blocked on Windows is a surprise to investigate, not a pass.

Names used here come from the source:

- MSI: `deploy/msi/dataspace-dlp-agent.wxs`, built by `scripts/build-msi.sh`. Properties
  `SERVER` and `TOKEN` (TOKEN is in `MsiHiddenProperties`). Install folder
  `%ProgramFiles%\Dataspace One` holding `dssone-agent.exe` and `dssone-browser-host.exe`.
  The package runs `dssone-agent.exe install -server "[SERVER]" -token "[TOKEN]"` as a
  deferred custom action and `dssone-agent.exe uninstall` on removal.
- Service: name `DataspaceDLPAgent` (`internal/agent/service/service.go`), recovery actions
  restart after 10 s / 30 s / 60 s.
- Data directory: `C:\ProgramData\Dataspace\DLP` (`config.DefaultDataDir()`).
- Agent subcommands (`cmd/dssone-agent/main.go`): `install`, `uninstall [-purge]`,
  `enroll`, `run`, `status`.
- Verdict pipe: `\\.\pipe\dataspace-dlp-verdict`.
- Patch prompt (`internal/agent/patch/twophase.go` `buildPrompt`, shown by
  `prompt_windows.go` via `WTSSendMessageW`): title "Software update ready"; Yes = install
  now, No = remind me later; times out after 60 minutes (`promptTimeout`) and a timeout is
  never consent.

Every case: ID, precondition, steps, expected, evidence, script function.

## A. Install, service, enrollment

### WIN-001 Silent MSI install
- **Precondition**: clean snapshot; staging enrollment token; MSI from `scripts/build-msi.sh`.
- **Steps**: elevated prompt:
  `msiexec /i DataspaceOneAgent.msi SERVER=https://<staging>:8443 TOKEN=<token> /qn /l*v %TEMP%\dssone-install.log`
- **Expected**: exit code 0; files under `%ProgramFiles%\Dataspace One`; the install log does
  **not** contain the token value (MsiHiddenProperties); first item to confirm per the .wxs
  comment: `[SERVER]` and `[TOKEN]` were substituted into the deferred action. If they were
  not, the agent refuses with "enroll: -server and -token are required" and the install fails
  with `Return="check"`; that is a FAIL of the package, not of the agent.
- **Evidence**: install log, MsiInstaller event 11707 (or 11708 on failure), directory listing.
- **Script**: `Test-Install`

### WIN-002 Service registered and running
- **Precondition**: WIN-001 passed.
- **Steps**: `sc.exe query DataspaceDLPAgent`; `sc.exe qfailure DataspaceDLPAgent`.
- **Expected**: STATE RUNNING; recovery actions restart/10000, restart/30000, restart/60000.
  SCM event 7045 (installed) and 7036 (running).
- **Evidence**: command output, event log.
- **Script**: `Test-Service`

### WIN-003 Enrollment against staging
- **Steps**: `"%ProgramFiles%\Dataspace One\dssone-agent.exe" status`.
- **Expected**: reports enrolled, the staging server URL and a device id; the device appears in
  the console under the test tenant with the machine's hostname.
- **Evidence**: status output, console device page.
- **Script**: `Test-Enroll`

### WIN-004 Heartbeat visible in console
- **Steps**: wait two heartbeat intervals; open the device page.
- **Expected**: last-seen within the interval; `shim_healthy` false (no Windows shim exists);
  compliance probe `enforcement_capable` reports not capable.
- **Evidence**: console screenshots.
- **Script**: `Test-Heartbeat`

### WIN-005 MSI repair
- **Steps**: `msiexec /fa DataspaceOneAgent.msi /qn /l*v %TEMP%\dssone-repair.log`; delete
  `dssone-browser-host.exe` first to give repair something to restore.
- **Expected**: file restored; service still running; identity under the data directory
  unchanged (same device id in `status`); the install custom action does not re-run
  (`NOT Installed`).
- **Evidence**: repair log, `status` before and after.
- **Script**: `Test-Install -Repair` (dry-run prints the command)

### WIN-006 Upgrade over a previous build (MSI major upgrade)
- **Precondition**: previous build installed and enrolled.
- **Steps**: install the new MSI with the same SERVER/TOKEN.
- **Expected**: `MajorUpgrade` replaces the product. `RemoveExistingProducts` runs first, and
  the old package's `RunAgentUninstall` (`REMOVE~="ALL"`) removes the service, keeping the
  identity; the new package's `RunAgentInstall` then registers it again. Same device id
  after, and exactly one `DataspaceDLPAgent` service. (The package once skipped the uninstall
  during an upgrade; the new `install` then refused the existing service and the upgrade
  rolled back. This case is what would have caught it.)
  Installing an **older** MSI over a newer one fails with "A newer version of the Dataspace
  One agent is already installed."
- **Evidence**: logs, `status`.
- **Script**: `Test-Upgrade -Mode Msi`

### WIN-007 Self-upgrade via patch distribution
- **Precondition**: a patch deployment of the newer agent package targeting the device.
- **Steps**: let the two-phase engine stage and install it.
- **Expected** (`internal/agent/patch/selfupgrade.go`): the binary is swapped, the agent
  exits with `ErrRestart`, SCM recovery starts the new binary; `upgrade.json` marker in the
  data directory goes `pending` and is cleared once the new binary runs 10 minutes or checks
  in. A new binary that fails to become healthy within 3 starts is rolled back to the
  previous one and reported `failed` once.
- **Evidence**: marker file contents over time, versions in `status`, console target state.
- **Script**: `Test-Upgrade -Mode SelfUpgrade`

### WIN-008 Uninstall leaves no residue
- **Steps**: `msiexec /x DataspaceOneAgent.msi /qn /l*v %TEMP%\dssone-uninstall.log`.
- **Expected**: service `DataspaceDLPAgent` gone (`sc.exe query` returns 1060); no files under
  `%ProgramFiles%\Dataspace One`; no driver or minifilter registered (`fltmc filters` lists no
  Dataspace filter, and none was ever installed); the verdict pipe absent. The data directory
  is left unless `dssone-agent uninstall -purge` was used; record which.
- **Evidence**: commands output, `fltmc filters`.
- **Script**: `Test-Uninstall`

## B. DLP channels

Channel names are those in `internal/agent/collector/collector.go`,
`internal/policy/model.go` and [../features/02-data-channels.md](../features/02-data-channels.md).
For each channel: publish a **monitor** policy (verdict recorded, nothing blocked), run the
step, then publish an **enforce** policy with verdict `block` and repeat. Test content is the
synthetic Aadhaar-style canary (see [scripts/README.md](scripts/README.md)).

Enforce-mode expectation for every channel on Windows: **expected: detect-only until the
minifilter is built and signed**, except where a user-mode path can act (browser extension
channels), noted per case.

| ID | Channel | Steps | Monitor expected | Enforce expected | Script |
| --- | --- | --- | --- | --- | --- |
| WIN-101 | `usb` | Copy canary file to the test USB stick (physical host) | Event with hardware serial identity (`usbid_windows.go`), operation `file_copy`/`create` | detect-only until the minifilter is built and signed; also check a read-only rule (allow `read`, block writes) records the right verdict per operation | `Test-ChannelUsb` |
| WIN-102 | `print` | Print the canary to the physical and PDF printer | Event with printer destination | detect-only until the minifilter is built and signed (no print-path block exists) | `Test-ChannelPrint` |
| WIN-103 | `clipboard` | Copy canary text in Notepad | `clipboard_copy` event | detect-only until the minifilter is built and signed | `Test-ChannelClipboard` |
| WIN-104 | `browser_upload` | Upload canary in Chrome and Edge with the extension; then remove the extension and repeat | Event via `dssone-browser-host.exe`; none without the extension | Extension path may block in user mode: record what it does; without the extension no event and no block | `Test-ChannelBrowserUpload` |
| WIN-105 | `ai_prompt` | Paste canary into the AI assistant prompt | `ai_prompt` event | Extension may block/redact before submission; record | `Test-ChannelAiPrompt` |
| WIN-106 | `ai_response` | Ask the assistant to echo the canary | `ai_response` event | Detective only by design (reply already rendered; see `internal/policy/model.go`) | `Test-ChannelAiResponse` |
| WIN-107 | `network_share` | Copy canary to the SMB share mapped as a watched root | Event with destination kind `share` | detect-only until the minifilter is built and signed | `Test-ChannelNetworkShare` |
| WIN-108 | `fim` | Modify a file in the configured FIM watch list | `fim` event with no destination | Detective by definition | `Test-ChannelFim` |
| WIN-109 | `file` | Write canary under a watched directory | `file` event, content classified | n/a (internal) | `Test-ChannelFile` |
| WIN-110 | `email` | Send canary from Outlook and Gmail | **Expected: no event.** `email` is a policy channel with no endpoint collector (02-data-channels.md lists email gateway as not started). Record any event as a finding | n/a | `Test-ChannelEmail` (SKIP by default) |
| WIN-111 | `cloud_sync` | Drop canary into a OneDrive-synced folder | **Expected: no `cloud_sync` event** (constant declared, no emitter); a `file` event if the folder is a watched root | n/a | `Test-ChannelCloudSync` (SKIP by default) |
| WIN-112 | `archive` | Zip the canary | **Expected: no `archive` event** (constant declared, no emitter) | n/a | `Test-ChannelArchive` (SKIP by default) |
| WIN-113 | `screenshot` | Screenshot the canary on screen | **Expected: no event** (policy channel only, no collector) | n/a | `Test-ChannelScreenshot` (SKIP by default) |
| WIN-114 | discovery | Leave canary on disk; start a discovery scan; interrupt it with a reboot | Finding reported; scan resumes from its checkpoint, not from zero | n/a | manual |

## C. Two-phase patch install

Preconditions: patch distribution enabled on staging; a test package approved; deployment
with a deadline, a defer step (`DeferStepMinutes`), a maintenance window and a reboot policy.
Rules under test are in `internal/agent/patch/decide.go`.

| ID | Case | Steps | Expected | Script |
| --- | --- | --- | --- | --- |
| WIN-201 | Stage | Create the deployment | Target goes `assigned` -> `downloading` -> `staged`; staged file hash matches the signed ticket | `Test-PatchTwoPhase -Phase Stage` |
| WIN-202 | Install/Defer prompt | Logged-in user present | "Software update ready" box in the active console session; Yes installs, No defers to `min(now + step, deadline)`; target `deferred` | `Test-PatchTwoPhase -Phase Prompt` |
| WIN-203 | Defer ceiling | Defer repeatedly | No deferral ever passes the deadline; after it, the box shows the non-deferrable OK message and no Yes/No | manual |
| WIN-204 | Prompt timeout / no session | Leave unanswered 60 min; repeat with no user logged on | NoAnswer: never treated as consent; asks again later | manual |
| WIN-205 | Deadline | Let the deadline pass | Installs by itself, only inside the maintenance window, never prompts again | `Test-PatchTwoPhase -Phase Deadline` |
| WIN-206 | Admin install-now | Console "Install now" (`install_staged` command) | Installs regardless of earlier deferrals; waits for the window unless the admin asked to ignore it and the policy allows | `Test-PatchTwoPhase -Phase AdminInstall` |
| WIN-207 | admin_only | Deployment marked admin_only | User sees no Install/Defer choice; only admin or deadline installs | manual |
| WIN-208 | Reboot handling | Package needing reboot; policies `never`, `in_window`, `at_deadline` | Target `pending_reboot`; reboot only as the policy allows; `reboothealth` sees the agent healthy afterwards | manual |
| WIN-209 | Rollback | Package whose installer fails (bad exit code) | Target `failed` with the exit code; system state unchanged; retry bounded by max retries | manual |
| WIN-210 | Corrupted staged file | Flip a byte in the staged file before install | Install refused (re-hash mismatch); target `failed`; nothing executed | `Inject-Failures.ps1 -Case StagedHash` |

## D. Keys, offline, certificates

| ID | Case | Steps | Expected | Script |
| --- | --- | --- | --- | --- |
| WIN-301 | Key rotation | Server operator: `dssone-server -rotate-patch-key -rotate-patch-key-reason "lab rotation"` (needs `DLP_CA_KEK`), restart API replicas; then deploy a package signed by the new key | Device receives the signed rotation document on sync and pins the new key; the new-key ticket verifies; old-key tickets still verify until retired | manual (server side) |
| WIN-302 | Revoke old key | Rotate again with `-rotate-patch-key-revoke-old` | Device stops trusting the old key; a ticket signed by it is refused | manual |
| WIN-303 | Offline operation | Disconnect network for 2 h; generate channel events | Events spooled locally and uploaded on reconnect without loss or duplication; policy keeps applying | `Inject-Failures.ps1 -Case Offline` |
| WIN-304 | Certificate renewal | Shorten device certificate lifetime on staging (or wait for renewal threshold) | Agent renews over mTLS without re-enrollment; pinned patch keys preserved across renewal | manual |
| WIN-305 | Kill switch | Admin disables enforcement for the tenant | Delivered on heartbeat; decision loop keeps reporting with verdicts suppressed | manual |
