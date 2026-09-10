# The endpoint agent

M1 target: **Windows, user mode, monitor only.** The agent evaluates policy and reports;
it blocks nothing. Enforcement arrives with the kernel filter in M2, after the detection
engine's false-positive rate has been measured against real traffic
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

## Windows implementation

| Channel | API | Notes |
| --- | --- | --- |
| File | `ReadDirectoryChangesW`, overlapped, `FILE_FLAG_BACKUP_SEMANTICS` | Bounded 1 s wait so cancellation is prompt; `CancelIoEx` on exit. Shares read/write/delete so watching never locks a user's folder. |
| Removable | `GetLogicalDrives` + `GetDriveType`, 2 s poll | A new removable volume is an event in itself, and starts a watch on that volume. `GetVolumeInformation` supplies the serial, which is what lets a policy name one approved stick. |
| Clipboard | `GetClipboardSequenceNumber` poll, then `CF_UNICODETEXT` | The sequence number needs no clipboard lock, so polling is cheap; the clipboard is only opened when it actually changes, and released immediately — holding it freezes copy-and-paste desktop-wide. |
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

The Windows collectors are the largest remaining risk in M1 and the reason the milestone
still needs a real machine before anything ships. Specifically unproven: the
`ReadDirectoryChangesW` overlapped loop under load and on volume removal, clipboard
contention with a real desktop session, `EnumJobsW` buffer sizing against a real spooler,
and service lifecycle under the SCM.

`make vet-windows` builds and vets both Windows architectures. It runs as part of
`make lint`, so a compile error in code nobody on the team can run locally is caught on
every change rather than at release time.

## Running it

```bash
make agent-windows
```

```bash
dlp-agent.exe enroll -server https://dlp.example.com:8443 -token dsdlp_ent_...
```

```bash
dlp-agent.exe run
```

State lives under `%ProgramData%\Dataspace\DLP` — not a user profile, because the agent
runs as a service, must survive a profile being deleted, and its state must not be
writable by the user it is watching.

For development on macOS or Linux the same commands work with the polling collectors:

```bash
go run ./cmd/dlp-agent enroll -server https://localhost:8443 -token dsdlp_ent_... -insecure
```
