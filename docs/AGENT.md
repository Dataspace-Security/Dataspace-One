# The endpoint agent

One agent, `dssone-agent`, on Windows, macOS and Linux, for every product: DLP, patching,
vulnerability assessment, inventory and app control. A per-user **session helper**
(`dssone-session`) runs in each person's desktop session for the things a service cannot
do there: the clipboard, screen watermarks, and focus tracking for Remote Desktop pastes.

**What it enforces depends on the operating system.** On Linux the agent blocks through
fanotify (file opens for USB, network shares, Bluetooth, messaging apps, file-transfer
clients and RDP drive redirection, and program launches). On Windows and macOS the kernel
components (a minifilter and an Endpoint Security extension) build in CI but are not signed
or loaded, so those channels are monitor-only; the browser, AI prompts, email, clipboard,
print and git push are enforced in user mode on all three. The generated table is
[SUPPORT_MATRIX.md](SUPPORT_MATRIX.md); the kernel components are
[ENFORCEMENT_SHIMS.md](ENFORCEMENT_SHIMS.md). New rules start in monitor
([ADR-0002](adr/0002-monitor-before-block.md)).

## Structure

```text
  collectors                decision loop              sync
  ──────────                ─────────────              ────
  file       ─┐                                    ┌─► spool ─► upload ─┐
  removable  ─┤                                    │   (disk)           │
  clipboard  ─┼─► observations ─► inspect          │                    ▼
  print      ─┤     (bounded     classify  ─► verdict            control plane
  net share  ─┘      channel)    evaluate                               │
                                    ▲                                   │
                              policy cache ◄── verify (pinned key) ◄─────┘
                               (signed, on disk)
```

The shape matters more than the parts. **Nothing in the observation path waits on the
network.** The decision loop reads policy from a local cache and writes to a local spool;
uploading is a separate goroutine that can fail and retry for a week without the endpoint
noticing. That is what makes a laptop off the corporate network a protected laptop.

| Package | Responsibility |
| --- | --- |
| `internal/agent/collector` | Observation types and the `Collector` interface |
| `internal/agent/collectors` | Per-platform watchers — Windows native, plus portable versions |
| `internal/agent/decision` | Inspect → classify → evaluate → verdict, with an LRU verdict cache |
| `internal/agent/policycache` | Signed bundle verification, anti-rollback, atomic swap, rollback |
| `internal/agent/spool` | Encrypted, bounded, disk-backed FIFO |
| `internal/agent/client` | Enrollment, renewal, heartbeat, policy long-poll, event upload |
| `internal/agent` | Wiring and the run loops |

## What else runs in the agent

Each of these is off until the signed policy bundle or the signed ops settings document
asks for it, so a device does only what its workspace switched on.

| Package | What it does |
| --- | --- |
| `internal/agent/printgate` | Holds every print job until decided: Windows spooler pause/resume/cancel, CUPS holds on Linux and macOS; page counts, approval, print-to-PDF files. |
| `internal/agent/screenwatch`, `screencap_*` | Saved screenshots read with OCR and vaulted on Block; capture tools recorded; macOS screen-recording permission holders. |
| `appchannels*.go`, `sessionclip*.go` | Bluetooth senders, messaging apps and FTP/SFTP clients (Linux blocks; Windows and macOS sample open files every two seconds); Remote Desktop pastes and hosted-session copies. |
| `internal/agent/appcontrol` | Program rules by hash, path, name and publisher; learning, audit and enforce; local administrators; privileged and portable launches. Linux blocks before launch; Windows applies the generated AppLocker/WDAC policy and ends a program after launch; macOS ends it after launch. |
| `internal/agent/aiproxy` | Optional loopback proxy (`ai_proxy_listen`) that judges direct calls to named AI APIs. Off by default. |
| `encrypt_glue.go`, `filekeys.go` | The encrypt verdict: `.dssenc` files with the workspace key; `dssone-agent open` decrypts on a workspace device. |
| `remediate_glue.go` | Signed `remediate` commands for data at rest: encrypt, move, quarantine, delete (only with an approval id inside the grant), and undoing a move or quarantine. |
| `internal/agent/discovery` | The disk scan, incremental (unchanged files are not re-read; every fourth scan is full), with owner and content hash per finding. |
| `internal/agent/netctx`, `fileowner`, `policycontext.go` | Facts for context conditions: corporate network, site, file owner. |
| `internal/agent/netscan` | Opt-in active network discovery from designated agents (private subnets only, rate-limited). |
| `internal/agent/osbaseline` | Configuration baseline checks every 4 hours, and approved remediations with rollback. |
| `internal/agent/patch`, `patchops.go` | The patch engine: WUfB settings, WSUS/WUA installs, ConfigMgr awareness, apt/dnf/yum/zypper pins, Snap/Flatpak, fwupd firmware, blackouts, pre/post scripts, failure classes, diagnostics, restart prompts, Wake-on-LAN, nearest-source measurement, disk-encryption key escrow, infrastructure inventory (databases, middleware, microcode, Hyper-V). |
| `internal/agent/throttle`, `budgetgate` | Below-normal priority, a 10% duty cycle for scans, pause on battery and while the user is active, metered-network awareness; CPU and memory budgets gated in CI. |
| `internal/agent/avinventory` | Antivirus/EDR products present, and Defender's missing exclusions ([AV_EXCLUSIONS.md](AV_EXCLUSIONS.md)). |
| `internal/agent/client` (`proxy_pac.go`, `pac`) | Reaching the control plane through a fixed proxy, a PAC file or WPAD ([deploy/proxy.md](deploy/proxy.md)). |

The offline buffer (`internal/agent/spool`) keeps at least 7 days or 500 MB of events,
whichever comes first, evicts lowest value first and never block or quarantine events, and
counts every loss in a ledger that survives restarts and reaches the server.

## Decisions worth knowing

**Collectors are deliberately dumb.** They notice that something happened and say so — no
inspection, no classification, no policy. All the interesting logic lives in one place that
runs everywhere, which keeps the per-platform code (the part that cannot be tested off its
own operating system) small and boring.

**The verdict is computed in monitor mode too.** `decision.Result` carries both `Verdict`
and `Applied`. Monitor mode records; enforce mode acts. Enforcement is therefore wiring a
shim to a decision that already exists, not retrofitting decisions later.

**Spool eviction has two rules.** A critical event (block, quarantine) is never discarded,
not even for another critical event — a spool full of evidence refuses new writes instead,
so "block events are never dropped once accepted" is a guarantee we can state plainly.
Below that, lowest importance first, oldest first within a tier. Discards are counted and
reported, because a gap nobody knows about is the worst outcome.

**The policy cache re-verifies on every load.** The bundle sits on a disk a local
administrator can write to; trusting it because we wrote it once would make the signature
decorative. A bundle that fails verification falls back to the previous one rather than
leaving the endpoint with no policy.

**Install order is verify → anti-rollback → self-test → persist → swap.** Nothing takes
effect until all of them pass, so a malformed or hostile bundle leaves the agent enforcing
exactly what it was enforcing before. The self-test runs the evaluator over built-in
fixtures: it cannot know whether rules are *correct*, but it catches a bundle that would
crash the decision loop on the first intercepted file — on one synthetic input, before it
is installed fleet-wide.

**No policy means allow-and-log.** An agent that has never received a bundle must not
invent one and must not block. Failing closed on first boot bricks the machine the agent
was installed to protect.

**Renewal generates a new key pair.** Re-certifying the existing key would mean a key
compromised once stays valid for the life of the device, and the 30-day certificate
lifetime would buy nothing.

**Every loop recovers from panics** and increments a crash counter that ships in the
heartbeat. A crashed agent is a machine with no protection and no telemetry saying so; the
counter is what makes a bad release visible during a staged rollout instead of after it.

## Device isolation: what stays reachable

An isolated device (`internal/agent/isolation`) keeps loopback, DHCP, ICMPv6, its own DNS
resolvers on port 53 (any resolver when the order allows DNS), the administrator's
exceptions, and one path out for the agent: the control plane, directly or through the
proxy the agent rides to it (the explicit setting, or the environment or system proxy it
falls back to). The exceptions are for every program. The control plane and its proxy are
kept for the agent alone, as tightly as each firewall can express it: a corporate proxy
that every program could use is the whole internet, and an isolation that leaves it open
is not one.

| OS | Rule that keeps the agent's path | Who else can use it (`control_path_scope`) |
| --- | --- | --- |
| Linux, nftables | `ip daddr <addr> tcp dport <port> socket cgroupv2 level 2 "system.slice/dssone-agent.service" accept`; everything else to it falls to the chain's `policy drop` | nobody (`agent`) |
| Linux, iptables | `-A DSSONE-ISO-OUT -d <addr> -p tcp --dport <port> -m cgroup --path system.slice/dssone-agent.service -j ACCEPT`, then `-j DROP` | nobody (`agent`) |
| Linux, no usable cgroup | the same rules with `meta skuid 0` / `-m owner --uid-owner 0` | every root process (`root`) |
| macOS, pf | `pass out quick proto { tcp udp } from any to <addr> port <port> user 0`, then `block drop quick all` | every root process (`root`) |
| Windows, WFP | in our own WFP sublayer (`ALE_AUTH_CONNECT_V4/V6`): permit `<addr>:<port>` tcp/udp for `ALE_APP_ID` = the agent's executable (hard permit), then block the same `<addr>:<port>` for everyone; the Windows Firewall block rules leave the address out | nobody (`agent`) |
| Windows, WFP unavailable | none: the proxy and control plane addresses are left out of the block rules | every program (`all`) |

- **Linux** matches the agent by its systemd service cgroup, read from `/proc/self/cgroup`
  at each apply, so it is the unit's real name. It is used only on the unified (v2)
  hierarchy at `/sys/fs/cgroup` and only for a `.service` cgroup, which holds that
  service's processes and nothing else; an agent started by hand from a login session, or
  a hybrid v1/v2 system, gets the uid rule instead. When `nft` or the kernel refuses the
  cgroup match (nftables before 1.0, Linux before 5.13, a kernel without `xt_cgroup` for
  iptables) the backend writes the uid rules and reports `root`. The rule holds the
  cgroup's id, and systemd makes a new cgroup each time the service starts; the agent
  writes its rules again as soon as it starts, so for that moment it is the restarted
  agent's own connection that is refused, never another program's.
- **macOS**: pf has no notion of a process or a launchd job, only a socket's user. The
  agent runs as root, so **any other root process on the Mac can still reach the control
  plane and the proxy** while it is isolated, and through the proxy the internet.
- **Windows**: a Windows Firewall block rule cannot exempt one program (`program=` narrows
  a rule to a program, never to "all but" one), and setting the profiles' default outbound
  action to block does not deny other programs either: every enabled outbound allow rule
  already on the machine lets its program past a default block. So the netsh block rules
  leave the control plane and proxy addresses out, as before, and the agent's service adds
  Windows Filtering Platform filters of its own from user mode (`isolation/wfp.go`,
  `fwpuclnt.dll`, no driver): a persistent provider and sublayer with fixed keys
  (`cb5278c7-4cd5-459c-90a7-0b844a270289`, `a3e4dc21-808a-4240-b3d3-27754108144a`),
  sublayer weight `0xFFFF`, and per control path destination in `ALE_AUTH_CONNECT_V4/V6` a
  permit (weight 15, `FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT`) on remote address, port,
  TCP/UDP and `ALE_APP_ID` = the agent's executable, and a block (weight 1, an ordinary
  filter block, which WFP makes hard) on the same address and port for everyone else.
  - Arbitration: within our sublayer the heavier permit decides for the agent; everyone
    else gets the block. Across sublayers a block beats every soft permit, including
    Windows Firewall's built-in outbound allows. The agent's hard permit cannot be
    overridden by an ordinary block in a later sublayer, but a "veto" still can, so the
    netsh rules keep leaving the address out rather than counting on the hard permit to
    beat them. **A third-party product with its own sublayer evaluated before ours (one at
    the same weight is ordered arbitrarily) that hard-permits a program to the same
    destination could still override our block for that program.**
  - Persistence: the session is not dynamic and everything is `FWPM_*_FLAG_PERSISTENT`,
    so an agent crash or restart does not lift the scoping (a dynamic session would, which
    fails open). Apply is one transaction: delete every filter under our provider, add the
    provider and sublayer if missing, add the new filters; a restarted agent re-applies the
    same way. Release (code, expiry, `dssone-agent isolation release` with the agent
    stopped, uninstall) enumerates every filter, deletes those whose provider is ours,
    then the sublayer and the provider. It needs no memory of what was added.
  - The permit names the agent by its executable's path. Self-update and rollback swap
    the binary in place at that one path (`selfupdate.Paths.InPlace`), so the updated
    agent matches the permit even before it re-applies.
  - `control_path_scope` is `agent` only when the filters went in. When they cannot be
    written (the Base Filtering Engine service stopped, a 32-bit build), the block rules
    still go in, **every program can reach the control plane and the proxy**, the scope
    is `all`, and the agent logs why.
  - Other ports on the control plane and proxy addresses stay open to every program, as
    for any Windows exception. (The agent's own proxy lookup and connection are
    in-process, `internal/agent/client/proxy_windows.go`, so the app-id permit covers
    them.)
- Replies are never scoped and need not be: a reply comes in only on a connection the
  device opened to that address and port.
- DNS to the device's resolvers stays open to every program, as before; a resolver that
  forwards to the internet is a narrow channel out (DNS tunnelling) that isolation does not
  close.

**The scope is reported, not implied.** Each backend says which programs its rules let
through (`Backend.Scope`); the agent sends it with the `applied` report
(`protocol.IsolationReport.control_path_scope`, again if a later re-apply changes it), the
server stores it on the isolation (`device_isolations.control_path_scope`, migration
0125) and adds it to the audit entry and the "is isolated" notification, and the device's
Isolation panel in the console shows "Console path: agent only / open to root programs /
open to every program", the wider ones flagged, each with a one-sentence hint. An active
isolation from an agent too old to report it shows "Console path: not reported": those
agents left the path open to every program. On the device, `isolation-status.txt` and
`dssone-agent isolation status` say the same.

Tested by `internal/agent/isolation/scope_test.go` (the rule text per backend, the
fallbacks and the report) and, against real nftables and iptables, by
`TestNamespaceIsolationKeepsTheProxyForTheAgent`, which builds a throwaway user and
network namespace pair with a forward proxy and checks that the agent's cgroup reaches the
control plane directly and through the proxy while another cgroup reaches neither:

```sh
systemd-run --user --scope --quiet env DSSONE_ISOLATION_NETNS=1 \
    go test -count=1 -run TestNamespaceIsolationKeepsTheProxyForTheAgent ./internal/agent/isolation/
```

**No pilot may claim Windows isolation until every item below has passed on a real
machine.** The Windows filters are tested only as a plan and against a fake filter engine
(`internal/agent/isolation/wfp_test.go`); they have not run on Windows. Check on a real
machine behind a proxy, once with Windows Defender Firewall on for every profile, and
again with one third-party antivirus/firewall installed:

1. Isolate the device. The agent still checks in through the proxy, and the console shows
   "Console path: agent only".
2. `Invoke-WebRequest https://example.com -Proxy http://<proxy>:<port>` in PowerShell
   fails, and so does `Invoke-WebRequest https://<control plane>/` direct.
3. Kill the agent process (`taskkill /f /im dssone-agent.exe`, with service recovery off
   for the test): step 2 still fails. Start it again: it checks in, and
   `netsh wfp show filters` lists each of our filters once.
4. App id across an in-place update while isolated. Run a self-update. The old process is
   renamed aside (`dssone-agent.exe.prev`) before it exits, and may stop matching the
   permit, which names the original path. That is acceptable only if it exits within
   seconds: record how long it runs after the rename. The new process, at the original
   path, must match the permit at once and check in without a re-apply being needed.
5. Reboot while isolated. The filters are still there after boot (the Base Filtering Engine
   restores persistent filters), step 2 still fails, the agent reconnects through the
   proxy, and the console still shows "Console path: agent only".
6. Defender Firewall on for every profile, and one third-party antivirus/firewall: steps
   1-5 and 7 pass with each.
7. Release with the agent stopped. `taskkill /f /im dssone-agent.exe`, then
   `dssone-agent isolation release -code <code>`. Afterwards `netsh wfp show filters` (it
   writes `filters.xml`) has no filter, sublayer or provider named "DSS ONE device
   isolation", and the proxy is open to every program again: step 2's
   `Invoke-WebRequest` through the proxy succeeds. Repeat with the agent running, and with
   an uninstall.

## Antivirus and EDR coexistence (Rule 22)

- **What to exclude**: `docs/AV_EXCLUSIONS.md` and `docs/av-exclusions/*.json`, generated
  from `internal/avexclusions` (the console serves the same under Add devices, Antivirus
  and EDR exclusions). The list names DSS One's own programs, folders, processes, services
  and drivers per OS, in Defender, CrowdStrike, SentinelOne, Sophos, Trend Micro and
  Symantec shapes. `internal/avexclusions/sync_test.go` reads the MSI, nfpm, systemd and
  macOS package definitions and the agent's data folders, and fails if something installed
  is not on the list; the list carries a version that must rise with its content.
- **What the agent reports**: `internal/agent/avinventory` looks every six hours for the
  known products (service, install folder, daemon) and, on Windows, Security Center's list
  and Microsoft Defender's own exclusions and mode. A Defender in normal mode that does not
  exclude the agent's program or data folder is the coverage gap `av_exclusion_missing`.
  Other products' exclusions live in their consoles and are reported as unknown. The agent
  only reads: it never adds an exclusion or changes another product's settings.
- **What CI proves**: the `av-coexistence` job (`.github/workflows/ci.yml`,
  `scripts/test-av-coexistence.ps1`) switches Defender's real-time protection on with no
  exclusion for DSS One, lays the binaries down where the MSI puts them, runs the agent,
  the verdict server's tests and the AV inventory from there, and fails on any Defender
  detection, a changed or missing binary, or the agent no longer running. The MSI install
  is run with Defender on in `install-matrix.yml`. Other products are not tested in CI.

## Windows implementation

| Channel | API | Notes |
| --- | --- | --- |
| File | `ReadDirectoryChangesW`, overlapped, `FILE_FLAG_BACKUP_SEMANTICS` | Bounded 1 s wait so cancellation is prompt; `CancelIoEx` on exit. Shares read/write/delete so watching never locks a user's folder. |
| Removable | `GetLogicalDrives` + `GetDriveType`, 2 s poll | A new removable volume is an event in itself, and starts a watch on that volume. `GetVolumeInformation` supplies the serial, which is what lets a policy name one approved stick. |
| Clipboard | `GetClipboardSequenceNumber` poll, then `CF_UNICODETEXT` | The sequence number needs no clipboard lock, so polling is cheap; the clipboard is only opened when it actually changes, and released immediately — holding it freezes copy-and-paste desktop-wide. |
| Clipboard (Linux, macOS) | `dssone-agent session` in each person's session (XDG autostart, LaunchAgent), over `session.sock`, reading with xclip, xsel, wl-paste or pbpaste | The service has no display; the helper checks each text copy with the agent and clears a blocked one (ADR 0021). |
| Clipboard (service) | `dssone-session.exe` in each person's session, over `\\.\pipe\dataspace-dlp-session` | The service is in session 0 and cannot see a person's clipboard, so the collector above stands down there. The helper polls the sequence number, sends each copy and clears it on a block when nothing newer was copied (ADR 0021). |
| Print | `EnumPrintersW` + `EnumJobsW`, 2 s poll | Metadata only: document name, owner, page count. Job ids are recycled by the spooler, so the dedupe set expires hourly. |
| Machine ID | `MachineGuid` from the registry, hashed | Stable across agent reinstall; changes on re-image, which is correct. Hashed because there is no reason for us to hold the original. |
| Service | `golang.org/x/sys/windows/svc` | Reports `SERVICE_RUNNING` promptly and handles stop with a wait hint, so a busy agent is not killed mid-drain and counted as a crash. |

Noise filtering is not cosmetic. Office lock files, browser partial downloads, and
`AppData\Local\Temp` churn arrive thousands of times an hour on a normal machine; without
the filter the agent spends its whole CPU budget on files that vanish, and a half-written
temp copy of a document looks exactly like the document.

## Verification status

Honest accounting, because "it compiles" and "it works" are different claims.

| Component | Status |
| --- | --- |
| Spool, policy cache, decision loop, client, run loops | **Tested.** Unit and integration tests, plus an end-to-end test in `internal/agent/agent_test.go` that enrols a real agent against a real control plane over a real TLS handshake, publishes signed policy, drops a file with a synthetic Aadhaar number into a watched directory, and asserts a scored incident arrives in PostgreSQL. |
| Portable collectors (polling) | **Tested** — they are what the end-to-end test exercises. |
| Windows collectors (`*_windows.go`) | **Compiled and vetted for `windows/amd64` and `windows/386` on every `make lint`. Not executed.** They have never run on Windows. |
| Verdict channel semantics (`internal/agent/verdict`) | **Tested.** Framing, the decision budget, and every fail-open path — panic, evaluation error, overload, malformed frame, unknown version — over a loopback transport. Plus three end-to-end tests through a real control plane: a blocked copy is denied *and* reported, monitor mode never denies, and the console kill switch reaches the driver on the next heartbeat. |
| Verdict channel transport (`listener_windows.go`) | **Compiled and vetted. Not executed.** The named pipe, its DACL, and the anti-squatting create disposition have never run. |
| USB identity parsing (`usbid.go`) | **Tested.** A pure function over a device instance id, covered exhaustively -- including the port-derived ids that must *not* be treated as serials. |
| USB device-stack walk (`usbid_windows.go`) | **Compiled and vetted. Not executed, and the least-verified code in the repository.** `CM_Get_Parent` and `CM_Get_Device_IDW` are declared by hand because the pinned `x/sys` does not wrap them. Failure is bounded: every path returns an empty identity, and the volume serial the collector already read is unaffected. |
| Service definitions (`internal/agent/service/service.go`) | **Tested**, including against macOS's own parser: `plutil -lint` accepts the generated plist and round-trips paths containing `&`, `<` and spaces. That matters because launchd does not *report* a malformed plist — it ignores the file, and the service silently never registers. |
| Service registration (`install_windows.go`, `install_darwin.go`, `install_linux.go`) | **Compiled and vetted for all three. Not executed on any.** Windows is the consequential one: it is the path the MSI's custom action takes, and an installer that reports success while registering nothing leaves a fleet nobody is protecting. macOS and Linux both need root, which a development machine should not be handing out to prove thirty lines. |
| Certificate-verification guard (`refuseInsecureRelease`) | **Tested**, and exercised by hand both ways: a development build warns loudly every start, a build stamped with a release version refuses to run. The claim it implements had been written in a comment since `InsecureSkipVerify` was added and implemented by nothing. |
| Per-user registration (`user_linux.go`, `user_darwin.go`, `user_windows.go`, `install -user`) | **Linux executed end to end; macOS and Windows compiled and vetted, not executed.** On Linux the systemd user unit was installed and enabled, started the agent, a second `run` was refused by the instance lock, heartbeats carried `user_mode`, and `uninstall -user` removed the unit and kept the identity. The Windows Run entry's choice of `dssone-agentw.exe` has a unit test that runs on CI's Windows job. |
| Windows installer (`deploy/msi/`) | **Builds and is served, never installed.** Every deploy builds `DataspaceOneAgent-x64.msi` (about 5.8 MB) with msitools and serves it beside the agents. Read that carefully: wixl implements a subset of WiX and is silent about the rest. The first version built cleanly into a package whose custom actions pointed at an extension DLL that was not in it; a later one used a `ComponentGroup` the wixl in Ubuntu 24.04 aborts on, hard-coded version 0.0.0.0 (so no upgrade would replace the last), and kept the service across a major upgrade, so the new package's `install` would refuse it and roll back. `build-msi.sh` now asserts the package is self-contained, the token is in `MsiHiddenProperties`, the template is x64, the version is the one asked for, and the agent's deferred actions sit inside `InstallInitialize`..`InstallFinalize`. What is still unproven is everything that happens on a real machine. |

The Windows collectors are the largest remaining risk in M1 and the reason the milestone
still needs a real machine before anything ships. Specifically unproven: the
`ReadDirectoryChangesW` overlapped loop under load and on volume removal, clipboard
contention with a real desktop session, `EnumJobsW` buffer sizing against a real spooler,
and service lifecycle under the SCM.

The USB walk deserves the same precision. The part that reads a `USB\VID_0781&PID_5583\...`
string apart is pure and is tested against every shape worth caring about; the part that
obtains that string -- a volume handle, a storage IOCTL, a SetupAPI enumeration and a
cfgmgr32 parent walk -- has never run. Hand-declared syscall bindings are the one place in
this repository where compiling proves the least, because the compiler checks the Go and
nothing checks that the arguments match what the DLL expects.

For the verdict channel the split is worth being precise about, because "tested" would be
a misleading word for the whole of it. Everything that decides an outcome is tested; the
thirty lines that carry bytes are not. What is unproven there: whether the DACL admits the
driver's kernel-mode client at all, whether a 16-byte write over a byte-mode pipe is
delivered atomically under concurrency the way every `net.Conn` we can test is, and what
`Listen` actually returns when the pipe name is already taken.

`make vet-windows` builds and vets both Windows architectures. It runs as part of
`make lint`, so a compile error in code nobody on the team can run locally is caught on
every change rather than at release time.

## Running it

```bash
make agent-windows
```

One command deploys an endpoint. It enrols, remembers where it enrolled, registers the
agent as a system service and starts it — and it is re-runnable, because an installer that
failed halfway has to be fixable by running the same thing again:

```bash
dssone-agent.exe install dsone1.…
```

The console shows an **enrolment code** (`dsone1.…`) beside every new token. It carries the
control plane's address together with the token, so the code alone is enough, right after `install`, and nothing else
has to be typed or kept next to the secret. It is the same secret as the token inside it, and
is shown once. The older two-value form still works, for a plain token or to send one fleet to
a different listener (an explicit `-server` wins over the address in a code):

```bash
dssone-agent.exe install -server https://dlp.example.com:8443 -token dsdlp_ent_...
```

A code is only issued when the service has `-agent-url` set; without it the console shows no
install commands rather than ones that cannot work.

```bash
dssone-agent.exe uninstall
```

Tell the people whose machines you enrol what the agent records: publish the employee
notice (console **Settings › Employee notice**) and link
`https://<your-console-host>/notice/<workspace-slug>` from the install announcement. It
lists what is recorded (policy events only: which policy, data types, masked snippets,
channel, destination), what is never collected (screens, keystrokes, browsing history,
location, process lists), how long records are kept, and whom to contact. The browser's
block and warn messages link to it too. See
[deploy/README.md](deploy/README.md#tell-employees-what-is-recorded).

`uninstall` deliberately keeps the enrolled identity. That is what lets a machine come back
as *itself* after a reinstall rather than as a new device consuming a second licence seat
and orphaning its history; `-purge` removes it when that is genuinely what you want.
Retiring a device is a separate, deliberate act in the console.

The two halves are still available for anyone debugging:

```bash
dssone-agent.exe enroll -server https://dlp.example.com:8443 -token dsdlp_ent_...
```

```bash
dssone-agent.exe run
```

**`-insecure` is refused by release builds.** It is a development flag, and because enrolment now persists it, one hurried pilot would otherwise leave an endpoint skipping certificate verification for ever with nothing ever saying so. A development build warns on every start and reports it on every heartbeat, so the Devices page names any machine in that state.

`run` takes no arguments after enrolment. The control plane's address is written into the
agent's own config beside the identity, so the service definition does not carry a second
copy of it — a second copy is a second thing to be wrong, and the symptom of it being wrong
is an endpoint that starts, talks to nowhere, and looks healthy doing it.

The console builds these for you. Create a token on the Enrollment page and it prints the
command for each platform with the real token and address already in it — that page is the
only moment the token exists, so it is the only moment a ready-to-run command can be
assembled. Start the control plane with `-agent-url` so it knows the address to put in
them; without it the page shows a placeholder and says why.

**One-line install.** When the console also hosts the agent (`-agent-dist-dir`, set by the
Temps deployment, which bakes the binaries into the image), the page leads with one line per
platform that needs nothing on the machine first:

```powershell
$env:DSSONE_CODE='dsone1.…'; irm https://one.example.com/install/windows.ps1 | iex   # elevated
```

```bash
curl -fsSL https://one.example.com/install/unix.sh | sudo sh -s -- 'dsone1.…'
```

Each script downloads the agent from the console's origin, checks it against the published
`SHA256SUMS`, puts it in `C:\Program Files\Dataspace One` or `/usr/local/bin` (the service is
registered against that path, so it cannot be a temporary folder), and runs `install` with the
code. A re-run removes the old service first and keeps the enrolled identity. The checksum
catches a corrupt download, not a hostile origin: the sums come from the same place as the
binary, so the independent checks are the release checksums and attestation
(`.github/workflows/release.yml`). The Windows binary is not Authenticode-signed unless the build has a signing
certificate; your own CA works for machines you manage
([docs/deploy/internal-signing.md](deploy/internal-signing.md)), and otherwise SmartScreen may warn (docs/adr/0009). The Unix script has been run end to end against a
local server, including refusing a tampered download; the PowerShell script has not been run
on a Windows machine.

**The browser extension comes with it.** The scripts also fetch `dssone-browser-host` and put
it beside the agent, and `install` registers it as the extension's native messaging host. When
the server serves the signed extension (`dssone.crx` in `-agent-dist-dir`), the scripts pass
`-extension-update-url`, and a system install writes Chrome and Edge's force-install policy
pointing at `/downloads/extension/update.xml`. On Windows the browsers honour that only on
domain-, Entra- or MDM-managed machines; macOS needs an MDM profile. What is written where,
and those limits: [docs/deploy/browser-extension.md](deploy/browser-extension.md).

**How the browser host reaches the agent.** The browser starts `dssone-browser-host` as the
signed-in user; the agent answers it on a local channel. On Windows that is the named pipe
`\\.\pipe\dataspace-dlp-browser`. A system agent on Linux and macOS cannot use a socket in its
state directory, which only root can enter, so it serves from a runtime directory of its own:
`/run/dssone/browser.sock` on Linux (systemd creates `/run/dssone` for the unit through
`RuntimeDirectory=`) and `/var/run/dssone/browser.sock` on macOS (the agent creates it). The
directory is root-owned and 0755, so only root can put anything in it; the socket is 0666, so
every user's host can connect. The agent refuses to start the channel if the directory already
exists as a symlink, a file, or a directory another account owns, and clears a socket a crashed
agent left only after checking that nothing answers on it. Each connection is identified from the
kernel (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` on macOS), and its browser events are recorded
against that uid's account rather than the service account or anything the extension says;
answers go back only on the connection that asked, and a justification prompt can only be
answered by the account it was put to. A per-user agent keeps the socket in its own data
directory, 0600, and accepts only its own user. The host tries the system socket, then the
signed-in user's install, then the old location in the system data directory; `-data-dir`
makes it look in that one directory only. It refuses a socket served by any account but root or
its own user. Windows pipe connections are not identified yet: browser events there still carry
the agent's default user.

**Without administrator rights.** Run without elevation (or without `sudo`), the same scripts
install for the signed-in user instead of refusing: the agent goes to
`%LOCALAPPDATA%\Programs\Dataspace One` or `~/.local/bin`, keeps its state in
`%LOCALAPPDATA%\DSSONE` or `~/.config/dssone` (`~/Library/Application Support/DSSONE` on macOS), and runs `install -user`. That
registers it for that user alone: a Run entry under `HKCU` on Windows (starting
`dssone-agentw.exe`, the same agent built as a windowed program, so no console window opens at
sign-in), a LaunchAgent on macOS, a systemd user unit on Linux. It runs only while the user is
signed in, sees only the files they can read, and they can stop it; every heartbeat says so and
the console marks the device **user mode**. `run` holds a lock on the state directory, so a
second sign-in or a re-run cannot start a second agent on the same spool. On machines where
admin is blocked, programs in user folders are often blocked too (AppLocker, WDAC): there the
MSI, pushed by IT, is the only route. In automation, set `DSSONE_REQUIRE_SYSTEM=1` (in the
environment, or `$env:DSSONE_REQUIRE_SYSTEM = '1'`) so a run that is not elevated fails
instead of quietly installing for one user. The windowless Windows agent writes its log to
`agent.log` in its data directory (kept to about 10 MB, with one older file).

Verification: the Linux path has been run end to end (unit installed and enabled, agent started
by the user's systemd, a second copy refused, heartbeats carrying `user_mode`, uninstall
removing the unit and keeping the identity). The macOS LaunchAgent and the Windows Run entry
have not been run on those systems.

```bash
dssone-agent install dsone1.… -user      # dssone-agent.exe on Windows
dssone-agent uninstall -user             # keeps the identity; add -purge to remove it
```

**Fleet rollout on Windows: the MSI.** The deployment builds `DataspaceOneAgent-x64.msi` from
`deploy/msi/` on every deploy and serves it at `/downloads/agent/DataspaceOneAgent-x64.msi`,
listed in `SHA256SUMS`. It installs as SYSTEM, so users need no rights of their own: push it
with Intune (line-of-business app), Configuration Manager or Group Policy.

```bash
msiexec /i DataspaceOneAgent-x64.msi TOKEN=dsone1.… /quiet
msiexec /i DataspaceOneAgent-x64.msi SERVER=https://dlp.example.com:8443 TOKEN=dsdlp_ent_... /quiet
```

Its version is `0.1.<deploy run number>`, so each one upgrades the last, and an upgrade
removes the old service before the new one registers (the identity is kept). On a machine
first set up with the one-line installer, the package stops the running agent before
replacing its file (a `ServiceControl` row, run by Windows' StopServices) and `install` takes
the existing service over instead of refusing it. The build checks
the package's tables (no extension DLL referenced, `TOKEN` hidden from the log, x64, the
version, the agent's actions inside `InstallInitialize`..`InstallFinalize`) with both the
wixl in Ubuntu 24.04 and a newer one. It has **not been installed on Windows**; see the table
above. The macOS equivalent is the Unix script run as root, which is what Jamf and Intune for
Mac do with a script; a `.pkg` that MDM accepts needs an Apple Developer ID signature.

A system install keeps its state in a fixed system location: `%ProgramData%\DSSONE`,
`/Library/Application Support/DSSONE` on macOS, `/var/lib/dssone` on Linux. Not
under HOME, which `sudo` keeps on macOS: that put the root daemon's state in the very folder a
per-user install uses. An agent installed before the DSS One name kept its state in
`%ProgramData%\Dataspace\DLP`, `/Library/Application Support/Dataspace/DLP` or
`/var/lib/dataspace-dlp` (per user, `%LOCALAPPDATA%\Dataspace\DLP` or `~/.config/dataspace-dlp`)
and ran as the `DataspaceDLPAgent` service (`com.dataspace.dlp.agent` on macOS). The upgrade
stops and deletes that service, and the new agent moves the folder to its DSSONE name before it
reads any state -- a rename, or across volumes a verified copy, keeping the folder's ACL or owner
and mode -- so the device keeps its identity and is not enrolled a second time. The Windows
enrolment record moves from `HKLM\SOFTWARE\Dataspace\DLP` to `HKLM\SOFTWARE\DSSONE` the same
way. After that nothing reads the legacy locations (`internal/agent/config/migrate.go`). State
lives under `%ProgramData%\DSSONE` for the service — not a user profile, because
it must survive a profile being deleted, and its state must not be writable by the user it is
watching.

For development on macOS or Linux the same commands work with the polling collectors:

```bash
go run ./cmd/dssone-agent enroll -server https://localhost:8443 -token dsdlp_ent_... -insecure
```
