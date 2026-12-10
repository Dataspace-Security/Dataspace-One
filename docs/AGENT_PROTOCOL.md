# Agent ↔ control-plane protocol

Transport: HTTPS/1.1 + HTTP/2 with **mutual TLS**. Bodies are JSON (v1) with a documented
path to protobuf if event volume demands it. All endpoints are under `/api/agent/v1`.

## 1. Enrollment

```text
Installer (carries tenant enrollment token, short-lived, revocable)
   │
   ├─► POST /api/agent/v1/enroll
   │     { enrollment_token, machine_id, hostname, os, os_version,
   │       agent_version, csr }
   │
   ◄─┤ 201 { device_id, certificate, ca_chain, signing_public_key,
   │        patch_signing_keys, server_time, policy_bundle_version, config }
   │
   └─► persist cert + key in OS keystore (DPAPI / Keychain / kernel keyring)
```

- The enrollment token is **not** a long-lived credential. It is per-tenant, has a use
  cap and an expiry, and is rotated from the console. Only its SHA-256 hash is stored —
  the plaintext is returned once, at creation, and there is no endpoint that can show it
  again. Lifetime is capped at 90 days at the API, because "never expires" is what
  operators ask for and what leaks a year later. Tokens carry the `dsdlp_ent_` prefix so
  secret scanners can catch one pasted into a repository or a chat channel.
- `machine_id` is a stable hardware-derived identifier so that reinstalls re-bind to the
  same device record rather than creating duplicates. Note the consequence: a token
  holder can re-enroll an existing machine id, which supersedes that device's
  certificates. That is a real capability and it is why tokens are short-lived,
  use-capped, revocable, and audited.
- Two key sets are pinned here, over the token-authenticated connection, and renewal never
  changes either: `signing_public_key` verifies policy bundles, and `patch_signing_keys`
  (the deployment's active patch signing key plus recently retired ones, omitted when the
  server has no patch plane) verifies signed patch tickets (§7, "Patch assignments"). They
  are different keys so patch trust and policy trust stay separate. A device enrolled before
  patch distribution has no pinned patch key and refuses every patch install until it
  re-enrolls.
- Device certificates are short-lived (30 days) and renewed automatically at 50% of life
  over the same mTLS channel. A device that cannot renew for 60 days is quarantined in
  the console, not silently dropped.
- **A device whose certificate expired while it was offline recovers by itself.** Renewal
  cannot reach it: it is an mTLS call and an expired certificate fails the handshake. So the
  agent, noticing its certificate has lapsed, calls `POST /api/agent/v1/certificate/recover`,
  the second route on the listener that needs no client certificate (the first is
  enrollment). It sends the expired certificate, a CSR for a **new** key, and an ECDSA
  signature by the old key over both (`protocol.RecoveryDigest`); possession of that key is
  the credential, as it is for renewal. The server answers only if the certificate is one it
  issued, has **not been revoked or replaced**, and the signature verifies. **There is no
  limit on how long ago it expired**: a device is not removed by being switched off, however
  long that was. Every refusal is the same `403` with no reason. A revoked or retired device
  is enrolled again with a token, which is the point at which an administrator decides
  whether the machine should come back.
  - Recovery **does not retire the old certificate**: the answer can be lost on its way back,
    and the device has to be able to ask again. Instead the agent renews at once with the
    recovered certificate, which supersedes everything the device holds, and from then on a
    captured recovery request is refused. Until that renewal the old key can recover again,
    which is no more than it could do a moment earlier. The check that the old certificate is
    still live and the write of the new one are one transaction (`InsertRecoveredCertificate`),
    so a revocation can never be overtaken.
  - It is rate limited on the caller's address (its own bucket, apart from enrollment) and by
    how many certificates one certificate's key has been issued in a window. Failed tries are
    deliberately not counted against the certificate: it is not a secret, and counting them
    would let anyone who had seen it keep its device from recovering. It is audited as
    `device.certificate.recover` with how long the certificate had been expired.
  - **A leaked device key is therefore recoverable for ever, until revoked.** That follows
    from "no time limit"; the mitigation is revocation, and the audit entry makes a recovery
    after a long silence visible.
  - A `403` does not end the agent. It asks again every hour: the same answer covers a
    revocation and a bad minute on the server. A `401` on any sync loop is retried every 15
    minutes for the same reason (a renewal supersedes the certificate an in-flight request
    was signed with; a device can be reinstated).
- **Everything in the CSR except the public key is discarded.** The subject is built by
  the server from the assigned device id, so a device cannot name itself after another.
  The CSR signature is checked, which is what proves the requester holds the private key.
  Keys must be P-256/384/521, Ed25519, or RSA ≥ 3072.

### What decides which tenant an agent belongs to

Each tenant has its own issuing CA (ADR-0006). The tenant comes from **which CA verified
the chain**, and the device comes from the recorded `device_certificates` row — never from
a field inside the presented certificate. Three consequences worth stating plainly:

- A certificate issued under tenant A's CA cannot authenticate as tenant B. There is no
  field to misparse.
- A certificate genuinely signed by the tenant's CA but never recorded does not
  authenticate. That makes revocation effective and makes a crash between signing and
  recording fail closed.
- Revocation is enforced by the application, not by the handshake: the certificate stays
  cryptographically valid until it expires, so the handshake succeeds and the request is
  refused.

### Taking a device out of service

Two operations, and the difference matters:

| | Certificates | Can the machine id enroll again? | For |
| --- | --- | --- | --- |
| `POST /api/v1/devices/{id}/revoke-certificates` | revoked | yes | Suspected key compromise on a machine we still own. IT re-enrolls it. |
| `POST /api/v1/devices/{id}/retire` | revoked | **no** | The machine is gone. |
| `POST /api/v1/devices/{id}/reinstate` | stay revoked | yes | It came back. It enrolls afresh. |

Revoking alone is not a durable cut-off, and the reason is two bullets above: enrollment
upserts on `(tenant_id, machine_id)`, so anyone holding a live enrollment token — including
whoever has the laptop — can walk a revoked machine straight back in with a fresh
certificate. Retirement blocks that at the upsert, in the store rather than in the service,
so a future caller cannot route around it. The refusal is reported to the agent as the same
opaque rejection as every other enrollment failure: telling the caller "that machine is
retired" confirms the machine id is known and that somebody is watching.

Retiring revokes in the same transaction. A device marked retired whose certificate still
works is up to thirty days of exactly the access the operator was trying to stop.

Reinstating does not un-revoke. A credential revoked because a laptop was believed stolen
does not become trustworthy because the laptop came back; the machine enrolls again and is
issued a new certificate, and the old serial stays revoked in the record.

All three are admin-only and audited, and retirement requires a written reason — stored on
the device row and in the audit entry, because the case this exists for is the one where
somebody later has to know what was believed at the time.

Retired devices leave the fleet numbers: the dashboard's device counts and the staged-rollout
ring counts both exclude them. A machine that will never check in again would otherwise drag
"devices reporting" down for ever, and rollout promotion is gated on that ratio. They stay
in the console's device list, last and greyed, because a retired device and a device that
was never enrolled would otherwise look identical.

The agent listener runs `ClientAuth: RequestClientCert` — enrolling agents have no
certificate yet — and every route except `/enroll` refuses to run without one. `ClientCAs`
is nil on purpose and the CertificateRequest names no acceptable CAs: crypto/tls would
otherwise list every tenant CA in a field the protocol caps at 65535 bytes, which a few
hundred tenants exceed, and past the cap every handshake fails. Verification happens in
`VerifyPeerCertificate` instead, against the one tenant CA whose subject is the presented
certificate's issuer, taken from an in-memory index of the trusted CAs that is rebuilt
from the database on a two-minute timer and immediately when a new tenant's CA is minted.
The issuer name only picks the candidate; the chain must verify against it, and the
tenant is derived from the CA that verified it, never from the leaf. A certificate that
does not verify fails the handshake; no certificate completes it, and the handlers
decide. The agent never needed the advertised list: it has one certificate and presents
it regardless.

## 2. Steady-state operations

| Endpoint | Direction | Cadence | Purpose |
| --- | --- | --- | --- |
| `POST /heartbeat` | agent → server | 5 min (jittered ±20%; the server's `heartbeat_seconds` sets it) | Liveness, health counters, current bundle version, config hash |
| `GET /policy?since=<version>` | agent → server | long-poll, 5 min timeout | Fetch new bundle; server holds the connection until a new version exists or timeout |
| `POST /events` | agent → server | batched: 30 s or 100 events or 1 MB, whichever first | Event upload |
| `POST /approvals` | agent → server | on demand, at most once per `ApprovalCacheTTL` per distinct content | File a remote-approval request for one `approve`-gated browser/AI-prompt operation, or refresh the still-pending one already filed for the same content |
| `GET /approvals/{id}` | agent → server | polled in the background, ~5 s | Check a filed request for a decision |
| `GET /commands?since=<time>` | agent → server | long-poll, 30 s timeout | Pending operator commands |
| `POST /commands/{id}/result` | agent → server | on demand | The agent's answer to one command |
| `POST /findings` | agent → server | per scan batch | Data at rest, from the discovery scan |
| `POST /software` | agent → server | once per interval (default 24h) | Installed software, a full snapshot each time |

Long-poll rather than websockets for policy: it survives every corporate proxy, needs no
sticky sessions, and 5-minute worst-case policy latency is well inside the 15-minute
distribution target.

### The heartbeat response

```json
{
  "server_time": "2026-09-10T09:14:02Z",
  "renew_certificate": false,
  "cert_not_after": "2027-03-08T11:02:41Z",
  "enforcement_disabled": true,
  "enforcement_reason": "agents blocking the payroll run"
}
```

`renew_certificate` is decided by the server rather than by each agent's own clock, so a
fleet with skewed clocks still renews on schedule.

`update_required` (`{"minimum_version": "1.4.0", "running_version": "1.2.0"}`) is present
on every answer while the agent's version is below the minimum supported one -- the newer
of the platform's (`-min-agent-version`) and the tenant's (coverage settings). The agent
then takes its ring's update even on a metered connection, and the console shows the
device with the `unsupported_agent` gap.

The request's `health.drops` (`count`, `by_reason`, `by_priority`, `oldest_at`,
`newest_at`, `since`) reports what the spool lost since the last acknowledged beat, beside
the `events_dropped` count; the server stores each report (`device_event_drops`).

**The agent checks what comes back before it keeps it.** A renewal replaces the only
credential it has, and renewal is itself an mTLS call -- so an agent holding a certificate
that does not work cannot ask for one that does. Recovery is a person at the machine. The
agent therefore parses the certificate, confirms it is for the key it just generated,
confirms it is inside its validity window, and confirms it chains to the authority pinned at
enrollment; only then does it build a client from it, and only then does it write anything
to disk. A response that fails any of that leaves the working credential exactly where it
was.

A renewal may legitimately arrive under a **new** tenant certificate authority -- they carry
an expiry like anything else. That is accepted and logged, because there is no root above a
tenant CA and the agent cannot tell a rotation from a hostile re-pin by cryptography alone.
The bundle signing key is a different matter and is never re-pinned by a renewal: accepting
a new one there would make every renewal an opportunity to replace policy trust.

`enforcement_disabled` is the kill switch (ADR-0004 §4). It rides on the heartbeat because
the heartbeat is the one exchange that still works when policy distribution is the thing
that has gone wrong. An agent that receives it stops **applying** verdicts and keeps
evaluating and reporting them, so the incident that made someone throw the switch stays
visible while it is being dealt with. Failure to read the switch is not fatal on either
side: the server omits it and the agent keeps its current stance, rather than having a
fleet's enforcement flap on a database blip.

### Which bundle a device is offered

`/policy` does not serve the newest bundle; it serves the newest bundle whose rollout has
reached the calling device's ring (ADR-0004 §3). The ring comes from the device record —
never from the request — and a device whose ring cannot be read is treated as being in the
last ring, so a lookup failure delays a bundle rather than pushing it early.

One exception, and it is deliberate: a device reporting `since=0` holds no policy at all
and is offered the newest bundle that has reached any ring. Rings protect a fleet from a
change, and a machine with nothing has no position to protect.

## 2a. The verdict channel (kernel shim ↔ user mode)

Not a control-plane protocol — this one is local, between the enforcement driver and the
agent service on the same machine. It is documented here because it is a wire contract
between two components that ship and update separately, which is the same problem the rest
of this file is about.

Transport is a Windows named pipe, `\\.\pipe\dataspace-dlp-verdict`, with a DACL granting
SYSTEM and Administrators only. The pipe's first instance is created with a disposition
that fails if the name already exists: without that, a local user who wins the race at boot
owns the name, the driver connects to them, and they answer "allow" to everything.

```text
request   magic "DSVR" | version | id | pid | size | n | [len]string × n
response  magic "DSVR" | version | decision | reason | id       (16 bytes, fixed)
```

Length-prefixed binary rather than JSON, because the other end is kernel-mode code: a
parser it can implement with no allocation and no recursion is worth more than a format
that reads nicely in a log. Strings are positional and append-only, so a driver that stops
after `path` still works against a newer service — the fields it did not send come back
empty, which the policy evaluator already handles.

The driver is told about exactly two outcomes, `allow` and `deny`. It does not need the
difference between warn and justify — both permit the operation and hand the user
experience to the service — and every distinction the driver does not encode is one it
cannot get wrong. Both `block` and `quarantine` produce a deny; `quarantine` blocks the
operation and records it, keeping no copy of the file.

### Two deadlines, and why

| | Who enforces it | What happens on expiry |
| --- | --- | --- |
| 5 s | the driver | permits the operation; the only trace is a counter inside the driver |
| 2 s | the service | permits the operation, **records an event**, increments `verdict_timeouts` |

The gap is the design. Letting the driver's deadline expire produces a fail-open that is
invisible to the control plane; answering first produces one with a reason attached that
reaches the console and halts a staged rollout. A failure that can be seen is worth more
than three extra seconds of trying.

Every other path out is also an allow: a panic in the decision loop, an evaluation error,
more than 64 decisions already in flight, a frame that cannot be parsed, a version we do
not understand. The agent wrongly permitting a copy loses a file; the agent wrongly denying
one, or hanging, takes out every endpoint in the bank at the same moment.

`verdict_timeouts` and `shim_healthy` on the heartbeat come from here, and both gate
staged-rollout promotion (ADR-0004 §3). `shim_healthy` is a live connection count, not a
latch: the case worth catching is a driver that attached at boot and died an hour ago.

## 3. Event envelope

```json
{
  "schema": 2,
  "event_id": "01HZ...",
  "device_id": "dev_01HZ...",
  "occurred_at": "2026-09-09T15:32:04.117Z",
  "sent_at": "2026-09-09T15:32:34.002Z",
  "channel": "usb",
  "operation": "file_copy",
  "correlation_id": "0190f5a0-...",
  "severity": "high",
  "source_component": "filewatch",
  "os": "windows",
  "os_version": "10.0.22631",
  "provenance": "observed",
  "actor": { "user": "DOMAIN\\samiran", "sid": "S-1-5-21-...", "process": "explorer.exe" },
  "object": {
    "path": "C:\\Users\\samiran\\Documents\\Customer_Data.xlsx",
    "size": 2841923,
    "sha256": "9f2b...",
    "fuzzy": "3:AXGba...",
    "detected_type": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
  },
  "destination": { "kind": "removable", "vid": "0781", "pid": "5583",
                   "serial": "4C530001...", "volume": "E:" },
  "classification": { "label": "RESTRICTED", "confidence": 0.94, "user_applied": false },
  "matches": [ { "detector": "aadhaar", "count": 412, "confidence": 0.95 },
               { "detector": "in_bank_account", "count": 380, "confidence": 0.71 } ],
  "verdict": { "action": "block", "policy_id": "pol_01HZ...", "policy_version": 42 },
  "agent": { "version": "1.4.2", "bundle_version": 42 }
}
```

`classification.user_applied` is true when `label` came from a user-applied classification
floor (`detection.LabelFloor`, a `<path>.dlplabel` sidecar file) raising what detection and
EDM alone would have produced, rather than from `matches` or `datasets` — without it, a
floor-raised Restricted label with an empty `matches` array would look unexplained on the
wire. Omitted (false) on every event detection and EDM already account for on their own, so
it costs nothing on the overwhelming majority of events that never touch a sidecar. Each
finding under "Findings: data at rest" below carries the same field for the same reason.

`event_id` is client-generated (UUIDv7, matching `store.NewID()`). The server deduplicates
on `(tenant_id, event_id)`, which makes retries idempotent and lets the agent retry
aggressively without creating duplicate incidents — or, just as importantly, without
inflating an incident's event count, which volume-based risk scoring depends on.

The acknowledgement names every event as accepted, duplicate, or rejected-with-a-reason.
An agent drops exactly what it hears about and keeps the rest spooled. A storage failure on
our side is answered with 5xx and no acknowledgement at all, so the events stay on the
endpoint rather than being dropped on our floor.

Validation worth knowing about, because a rejected event is a silently lost event if the
agent does not log it:

| Rule | Why |
| --- | --- |
| `device_id`, if present, must match the client certificate | Otherwise one compromised endpoint can write history for the whole fleet |
| `channel` and `verdict` come from a fixed vocabulary | Free-text values quietly break every dashboard and policy that groups by them |
| `occurred_at` within 1 hour ahead / 400 days behind | Endpoint clocks drift; they do not drift by a year. 400 days is the default event retention: a laptop that was off the network sends everything it queued when it returns, and anything older than that would be swept at once, so it is refused as a broken clock. The server keeps a partition for each of the last 14 months (`events_ensure_past_partitions`) so a late event has somewhere to be stored |
| Batch of at most 200 events, 4 MB | The protocol's own 100-event, 1 MB batching with headroom |
| `health.events_dropped` is a delta, clamped at zero | It is added to a running total. A negative would let an endpoint erase its own record of having lost events |
| `destination.vid` / `.pid` are four lowercase hex digits | They reach a column every reader treats as an identifier. Normalised rather than rejected: a malformed vendor id is dropped and the event is kept, because it is not a reason to lose the fact that a restricted file was copied |

`destination.vid` and `.pid` are the USB vendor and product. Windows writes them uppercase
and every datasheet writes them lowercase, so `protocol.NormaliseUSBID` settles it — and
both ends call the same function, the agent so a fleet can be grouped by vendor and the
server because ingest is a boundary and an agent is a program on somebody's laptop. They
are sent even when `serial` is empty, which is the common case rather than an edge one: the
USB serial string descriptor is optional and for a device that omits one the model is the
whole identity the event carries.

Schema 2 (PRD 50) added the common envelope fields, all optional:

- `correlation_id` is one id per user action, shared by every event of it (the files of
  one copy, one upload, one print job). The agent infers the action from what the
  observations share (channel, operation, user, process and destination, within a 10 s
  idle gap and a 5 min span) unless the producer set one. Letters, digits and `. _ : -`,
  at most 128 bytes; anything else is dropped by the server.
- `severity` is `low`, `medium`, `high` or `critical`. Absent or unrecognised, the server
  derives it from the verdict and label and raises it to the risk band; a policy's
  configured severity overrides either.
- `source_component` names the collector or channel that produced the event.
- `os`, `os_version`: absent, the server uses the device record.
- `provenance` is `observed` or `inferred`. `admin_entered` is for records a person enters
  in the console; the server stores it as `observed` when an agent sends it.

Schema 0 and 1 events (older agents) are accepted unchanged and the server fills in what
it can; the stored row keeps the schema it arrived in.

**Never** in this envelope: file contents, unredacted match values, full clipboard text.
Redacted evidence, when the tenant enables it, goes in a separate `evidence` field, stripped
from all logs.

**That field is not encrypted, and earlier drafts of this document said it was.** What
`decision.captureEvidence` produces is JSON holding the detector name, the count, and the
mask the detector generated — `XXXXXXXX1234`, never the value. The masking is the
protection, and it is done before the bytes leave the endpoint, which is the property that
matters: there is no path by which a full Aadhaar number reaches the control plane.
Client-side encryption is what `EvidenceFull` would need, and `EvidenceFull` is deliberately
not implemented — policy validation rejects it at publish time so that nobody can configure
something that silently behaves as redacted. The column comment in `0005_events.sql` still
carries the old claim; it is an applied migration and its content is fixed, so the
correction lives here.

## 4. Offline behaviour

This is a contractual requirement, not best-effort.

```text
Server unreachable
   │
   ├─ Enforcement continues from the cached bundle. Unchanged. Indefinitely.
   ├─ Events append to an encrypted, size-capped, disk-backed FIFO spool
   │    · at least 7 days or 500 MB, whichever first: there is no age limit, so a
   │      device that stays dark keeps its events until it reports; only the size
   │      cap ever evicts
   │    · at the cap: evict the lowest value first (telemetry with nothing found,
   │      then logged findings, then warnings); never `block` or `quarantine`
   │    · every loss (evicted, refused, unreadable, unwritable) goes into a drop
   │      ledger on disk that survives restarts and is reported on the heartbeat
   │      (`health.drops`) until acknowledged -- never silently
   ├─ Backoff: 1s → 2s → … → 5 min, with jitter
   └─ On reconnect: drain oldest-first, rate-limited so a fleet returning from a
      network outage doesn't thundering-herd the ingest tier
```

The same holds when the outage outlasts the device certificate (30 days): the agent
recovers the certificate itself (§ enrollment, `certificate/recover`) and then drains the
spool. Only a device whose certificate was revoked needs a person.

Queued events are delivered however long the outage, up to the server's 400-day acceptance
window (§ ingest validation, the default event retention). A device dark for longer than
that loses only the events older than the window, which retention would have deleted anyway.
An incident opened by an event more than 72 hours old (`ingest.AnnounceMaxAge`) is recorded
and listed like any other but sends no notification or webhook: it is history delivered late,
not something happening.

A bundle older than `max_policy_age` (tenant setting, default 30 days) raises a device
health alert but **does not** disable enforcement.

## 5. Compatibility

- The server supports agents **two minor versions back**, minimum. Fleets do not upgrade
  atomically.
- Unknown JSON fields are ignored in both directions. New event fields are additive only;
  removing or retyping a field requires a `schema` bump.
- The bundle format carries its own version. An agent that receives a bundle it cannot
  parse keeps its current bundle and reports an error — it never falls back to no policy.

## 5. Findings: data at rest

`POST /findings` carries what a discovery scan found. It is a separate endpoint from
`/events` because the two things are different in kind, and conflating them costs more than
the endpoint saves.

An **event** is a fact about a moment. If the agent loses one, the copy to the USB stick
happened and nothing recorded it — so events are spooled to an encrypted disk queue that
survives a week offline, and appended on arrival.

A **finding** is a statement about the present: "this file contains 412 Aadhaar numbers",
true until the file changes. So findings are not spooled — a lost batch is re-derived by the
next scan — and they are upserted on `(device, path)` rather than appended. Putting them in
`events` would make that table grow with the size of the fleet's filesystems rather than
with activity, and would fire incident correlation on every file sitting quietly on a disk.

```json
{
  "generation": "20260911T041233.114820000",
  "final": false,
  "findings": [
    { "path": "C:\\Users\\priya\\Documents\\customers.csv",
      "size": 2841923,
      "modified_at": "2026-03-14T09:12:00Z",
      "label": "RESTRICTED",
      "matches": [{ "detector": "aadhaar", "count": 412, "confidence": 0.95 }],
      "datasets": [{ "dataset": "customers", "records": 380, "fields": 4 }],
      "user_applied": false,
      "owner": "CORP\\priya",
      "sha256": "9f2c…64 hex…" }
  ]
}
```

`owner` (the file's owner as the operating system records it) and `sha256` (a digest of the
bytes read, sent only when the whole file was read) are optional and feed the data-hygiene
view only: orphaned data (owner not in the directory) and duplicates. The server keeps a
digest only if it is 64 lower-case hex characters, and never uses either for a verdict.

**Incremental scans.** The agent keeps an index of each file's size and modification time and
the finding it produced. A rescan does not read a file whose size and time are unchanged; it
re-sends the earlier finding in the new generation, so the server does not retire it. A new
agent version, a new bundle, a changed detector set or exclusion list, or every fourth scan,
reads everything again.

**Generations are how a deleted file leaves the inventory.** The agent never sends "this is
gone" — it could not, without remembering everything it has ever found. Instead every batch
in a scan carries the same generation, and the batch marked `final` causes the server to
delete that device's findings from any earlier generation. Retiring per batch instead would
delete the rows the scan has not reached yet and then put them back, so a console refreshed
during the hours a scan takes would show a fraction of the truth.

The device is taken from the client certificate and the body's `device_id` is ignored.
Retirement deletes rows, so a forged device id would be a way to wipe another endpoint's
inventory rather than merely to pollute it.

Findings carry detector names and counts, never values — the same rule as events.

## 6. Software: what is installed

`POST /software` carries a device's complete software inventory — fleet visibility's first
slice, a different question from anything else this protocol answers: not "did sensitive
data move" but "what does this device have on it".

Unlike findings, there is no generation and no `final` flag. Listing installed software is a
single, fast, in-memory operation — a registry read, not a filesystem walk that can run for
hours — so every report is already complete. The server replaces what it held for the device
with exactly what one request says, in the same transaction: upsert what is present, delete
what is not.

```json
{
  "sent_at": "2026-09-20T09:00:00Z",
  "items": [
    { "name": "Git", "version": "2.46.0", "publisher": "The Git Development Community" },
    { "name": "Notepad++", "version": "8.6.9", "publisher": "Notepad++ Team" }
  ]
}
```

The device is taken from the client certificate, the same rule `/findings` follows and for
the same reason: replacement deletes rows, so a forged device id would wipe another
endpoint's inventory rather than merely pollute it.

An empty `items` list is not a special case — it is reported the same way and retires
everything the server previously held for that device. A device that legitimately has
nothing installed, or whose lister found nothing, is reporting the truth.

## 7. Commands: operator-triggered actions

`GET /commands?since=<time>` and `POST /commands/{id}/result` are generic operator-command
plumbing: a console request queues a row, the agent's long-poll picks it up, and the answer
comes back over the second endpoint. Live ad-hoc query is the first thing built on it —
fleet visibility's third slice — and the label-floor write below is the second; the shape
exists so scan-now, collect-diagnostics, update, and uninstall can reuse the same wire path
rather than each growing their own long-poll and result channel.

```text
Console                          Server                           Agent
   │                                │                                │
   ├─► POST /api/v1/devices/{id}/query                               │
   │     { table: "device_info" }  │                                 │
   │                                │◄──── GET /commands?since=...  ──┤ (already held open)
   │                                │                                │
   │                                ├──── { commands: [ { id, kind: "query",
   │                                │        payload: {"table":"device_info"},
   │                                │        created_at } ], cursor } ──►│
   │                                │                                │
   │                                │◄── POST /commands/{id}/result ─┤
   │                                │      { result: {...} }         │
   │                                │                                │
   ◄─┤ 200 { command_id, status: "completed", result: {...} }        │
```

The console's request blocks on the same row, waiting up to 20 seconds for the agent's
answer; a device that does not answer in time is reported `"pending"`, not an error — the
command stays queued and is answered whenever the device next polls, and the `command_id`
is what a caller would use to check back.

A command's `payload` is opaque to the server: it is stored and handed to the agent
unexamined, and only the agent decides what it means. For `kind: "query"` that payload is:

```json
{ "table": "device_info" }
```

`table` names one of a fixed, agent-known fact set — never arbitrary SQL or a free-text
question. A device answering an operator's query is exactly the shape of capability a
compromised or spoofed control plane would want to abuse, and a fixed answer set bounds
what answering one can ever be made to do. `device_info` is the one table implemented
today:

```json
{
  "hostname": "alpha-laptop",
  "os": "windows",
  "agent_version": "1.4.2",
  "mode": "enforce",
  "bundle_version": 41,
  "uptime_seconds": 86400
}
```

A query for a table the agent does not recognise, or a command whose `kind` the agent does
not implement, is answered with `CommandResult.error` set — never dropped silently and
never left to hang the console's wait. `CommandResult` carries exactly one of `result` and
`error`; the agent decides which, and never posts both or neither once it has attempted an
answer.

The device on `POST /commands/{id}/result` is taken from the client certificate, the same
rule `/findings` and `/software` follow: a forged device id in the URL would let one device
answer, or silently consume, another device's command. An id that does not resolve to a
pending command owned by that device — unknown, someone else's, or already answered — is a
404, the same outcome for all three: a hostile guess at another device's command id looks
identical to a stale retry of its own.

Console-side authorization is triage work, not fleet administration: `investigatorOr403`
opens live query to every role but auditor, the same boundary triaging an incident already
draws, because reaching out and asking a device a bounded question is an investigative
action, not a change to what the fleet enforces.

The second kind built on this plumbing, `kind: "label"`, is a write rather than a question:
it sets or clears a `<path>.dlplabel` floor on the device's own disk, the console-dispatched
side of `dssonectl label set`/`clear` (§"User-applied classification" in
`docs/features/01-detection-classification.md`). Its payload:

```json
{ "path": "/Users/alice/Documents/q3-plan.docx", "label": "RESTRICTED" }
```

`path` is a file an earlier scan or event already reported for this device — the console has
no other way to know one, the same constraint `table` places on query. `label` names one of
the four built-in labels (case-insensitive) or one of the tenant's own custom labels
(`POST /api/v1/labels`, `docs/features/01-detection-classification.md`'s "Data classification
labels" entry), carried down in the signed bundle's own `labels` field and checked the same
way; omitting it (or sending `""`) clears any existing floor instead of setting one, rather
than this being a second command kind. The
agent answers with the same `CommandResult` shape query does — exactly one of `result` or
`error` — and `result` echoes back what happened:

```json
{ "path": "/Users/alice/Documents/q3-plan.docx", "label": "RESTRICTED" }
```

or, for a clear, `{ "path": "...", "cleared": true }`.

Unlike query, this is admin-only: `POST /api/v1/devices/{id}/label` is gated by
`adminOr403`, not `investigatorOr403`, because setting a floor changes what the device's own
decision loop and discovery scanner do with the file afterward — the same "fleet-changing,
not read-only" line `RetireDevice` and `RevokeUserSession` already draw against their own
endpoint-facing actions, not the lighter bar a read-only question clears.

### Command kinds today

Every command rides the same `GET /commands` long-poll and `POST /commands/{id}/result`
answer. A command that changes the device carries its authority **inside the payload**,
signed with a key the agent pinned at enrolment; the queue itself grants nothing, so a
compromised command queue cannot make an agent act. An agent that does not know a kind
answers "unsupported command kind".

| Kind | Payload | What the agent does |
| --- | --- | --- |
| `query` | `{table}` from a fixed set | Answers a bounded question (below). Read-only. |
| `label` | `{path, label}` | Sets or clears a classification floor on one file (below). |
| `isolate`, `release_isolation` | A `SignedOpsSettings` document | Applies it exactly as a polled one; the command only makes it faster. |
| `retrieve_file` | A retrieval id and a signed grant naming the one path | Uploads that file with `PUT /api/agent/v1/retrievals/{id}` with its SHA-256 in `X-Content-SHA256`. |
| `quarantine` | A grant signed with the tenant bundle key | Releases a file from the quarantine vault back where it was, or deletes it: one action on one vault entry. |
| `remediate` | A signed remediation grant | Data at rest: `encrypt`, `move`, `quarantine`, `delete`, and the undo actions `restore_move` and `restore_quarantine` (a label is applied with the `label` command). A delete grant must carry the approval id of the two-person approval; the agent refuses one without it even if the signature verifies. |
| `script` | A `SignedScriptJob` | Runs a library script pinned to a version and digest; answers with a `ScriptResult`. |
| `remote_session` | A `SignedRemoteGrant` | Offers a remote session to the person at the device. |
| `update`, `uninstall`, `install_staged`, `patch_status` | Patch assignments | See "Patch assignments" below. |
| `patch_scan` | none | Re-reads patch inventory now. Changes nothing. |
| `patch_diagnostics` | A one-request public key | Collects install and servicing logs, disk and power state, sealed to that key. |
| `wake_on_lan` | Hardware addresses and a broadcast address | Sends magic packets, only to the directed broadcast of one of its own networks. |
| `encryption` | Escrow or enable request | Reads and escrows disk recovery keys sealed to a one-request key, or (Windows, after a second person's approval) turns BitLocker on with the recovery password escrowed first. |
| `remove_agent` | none | Uninstalls the agent; the authenticated channel is the authorisation. |

### Patch assignments: `update`, `uninstall`, `install_staged`

The patch kinds are the fail-safe counterpart of the fail-open DLP core (ADR-0004): an
endpoint that cannot verify an assignment installs nothing. `update` now means "deliver this
signed assignment": download, verify and stage. The install happens later, on a trigger or
at the deadline, via `install_staged`. Both `update` and `uninstall` carry a signed ticket:

```json
{
  "package_id": "pkg-1", "kb": "KB5031234",
  "ticket": { "ticket": "<base64 signed bytes>", "signature": "<base64 Ed25519>", "key_id": "ed25519:ab12..." }
}
```

`ticket.ticket` is the exact JSON the server signed (never a re-serialisation), a
`PatchTicket`: `v`, `ticket_id`, `tenant_id`, `device_id`, `deployment_id`, `package_id`,
`operation` (`install` or `rollback`), `sha256`, `size`, `file_name`, `package` (the approved
`manifest.Package`, embedded so the agent installs exactly what was signed), `approval_refs`
(package and deployment approvers), `policy` (deadline, UTC `HH:MM` window, bandwidth, reboot
policy, admin-only, ignore-windows, defer step, policy revision), `issued_at`, `not_after`
and `key_id`. It is signed with the deployment patch signing key, not the per-tenant policy
key. `not_after` is the deadline plus 14 days, capped at 45 days from issue.

The agent verifies, failing closed in this order, and installs nothing on the first failure,
reporting why: a patch key is pinned (else "no pinned patch key, re-enroll"); the signature
verifies over the exact bytes under a pinned key; the JSON decodes strictly; tenant and device
equal the agent's own; now is within `[issued_at − 5m, not_after]`; the embedded package's
`sha256`, `size` and `package_id` equal the signed ones; `approval_refs` is non-empty; and the
tenant is entitled (`patcher` product, `windows` for Windows packages, `multi_os` otherwise).
A command with no ticket is refused as an unsigned assignment.

`install_staged` names an assignment the agent has already staged:

```json
{ "deployment_id": "d-1", "package_id": "pkg-1", "trigger_id": "t-9",
  "requested_by": "user", "ignore_window": false }
```

The agent re-verifies the ticket it holds before installing, re-hashes the staged file against
the ticket's `sha256`/`size`, and runs the disk/battery preflight. The command carries no
authority of its own: a forged, stale or premature one installs nothing.

#### The agent's two-phase engine (fail-safe)

`internal/agent/patch.Manager` runs in its own goroutines, started only on a device that has a
pinned patch key or staged work, and it shares nothing with the DLP loops except the agent's
recover wrapper. A patch error is logged and retried; a patch panic is recovered; neither can
stop a collector, the decision loop, the spool or the event upload. DLP stays fail-open and
the patch path stays fail-safe (ADR-0004), as two code paths.

- **Stage.** `update` verifies the ticket and writes
  `<data dir>/patch/staged/<deployment>__<sha256>/` (`ticket.json`, `state.json`, later
  `payload.bin`) under a root only SYSTEM/Administrators (Windows) or root (0700) can write,
  then answers at once with state `assigned`. Staged files are hash-checked, not encrypted.
- **Download.** In the background, resumable (HTTP Range into `payload.bin.part`), shaped by
  the ticket's `bandwidth_kbps`, paused by the disk/battery preflight. There is no window
  restriction on download. The SHA-256 and size are checked against the SIGNED TICKET, never
  against the grant's own `sha256`/`size`. A `presigned` grant is fetched over https (http only
  when the agent's own control-plane URL is http) with no client certificate and no redirects;
  a `stream` grant uses the mTLS client. A mismatch deletes the file and the same grant is not
  tried more than three times in a row.
- **Install, only on a decision.** An admin `install_staged`; the user answering "Install now"
  (not for an admin-only deployment, not after the deadline); or the deadline having passed
  with the maintenance window open. The user may defer only when the deployment is not
  admin-only and has a deadline, to `min(now + defer step, deadline)`, so a deferral can never
  move past the deadline. An admin request outside the window is remembered and runs when the
  window opens, unless it asked to ignore the window and the signed policy allows that.
- **Install body.** `VerifyTicket` again (so expiry counts), fresh hash + size check, preflight
  (a failure defers, it does not fail), `installing` persisted before the installer starts,
  the installer, then the result is reported. If the agent restarts while `installing`, the
  target is reported failed with an "outcome unknown" detail and is not installed again.
- **Reboot.** `Platform.Reboot` is called only when the ticket's `reboot_policy` allows it:
  `never` no; `in_window` inside the window; `at_deadline` at or after the deadline.
- **Prompt.** On Windows the service calls `WTSSendMessageW` to show a Yes/No box in the
  active console session (Yes = install now, No = defer, 60 minute timeout), so no user
  session helper is needed. No session, a timeout or any error is "no answer": it is never
  consent and does not move the deferral clock. macOS and Linux have no prompt yet (a stub that
  reports unsupported); the admin trigger and the deadline install work there unchanged.
- **Sync.** Every 30 s the manager looks at its work; it calls `patch/sync` when a state
  changed, every 5 minutes while holding staged work, and every 15 minutes when idle (inventory
  is attached then). It reports one server state at a time. Agent-side wire types are in
  `internal/protocol/patchsync.go`; the client calls are `PatchSync`, `PatchDownloadGrant`
  and `PatchContent` (`GET /api/agent/v1/patch/content/{deployment}/{package}` with `Range`).
- **Cleanup.** Staged items are deleted when the server cancels the deployment, when the ticket
  is past `not_after`, for failed leftovers after 7 days and installed records after a day;
  `.part` files after 24 hours; and oldest first once staged payloads pass 10 GiB. An item that
  is installing is never deleted.

#### Target states and `POST /api/agent/v1/patch/sync`

The server keeps one state per (deployment, device). It moves forward only:

```
pending -> assigned -> downloading -> staged -> installing -> installed -> verified
                                  \-> failed    staged <-> deferred    installing -> pending_reboot
```

The server sets `assigned` (the dispatcher queued an `update` command with the ticket) and
`verified` (inventory confirms the install). The device reports the rest through the sync
call, which needs the client certificate; tenant and device come from the certificate and
nothing in the body is trusted for identity.

```json
{
  "hostname": "pc-7", "os": "windows", "os_version": "Windows 11 (26100.1)", "build": 26100,
  "arch": "x64", "agent_version": "1.4.0", "reboot_pending": false,
  "inventory": [ { "kind": "kb", "id": "KB5031234" } ],
  "targets": [ { "deployment_id": "d-1", "package_id": "pkg-1", "state": "deferred",
                 "deferred_until": "2025-03-10T16:00:00Z", "detail": "", "exit_code": 0,
                 "trigger": "", "bytes_done": 0, "bytes_total": 0, "ticket_id": "..." } ]
}
```

The response is `{ "cancel": ["d-1"], "tickets": [ <SignedPatchTicket> ], "reject": { "d-2": "reason" } }`:

- `cancel`: deployments that are no longer active or whose package was revoked. Purge what you
  staged for them. Each is told once.
- `tickets`: replacement tickets where the deployment's delivery policy changed.
- `prestage` and `discard_prestage`: download-before-approval tickets and the deployments
  whose pre-downloaded payload to delete (see "Download before approval" below).
- `reject`: reports the server ignored, by deployment id. A stale or out-of-order report, an
  illegal transition, or a refused deferral changes nothing. Repeating the current state is
  harmless. Report `downloading` before `staged`: a device cannot skip a state.

Deferral is enforced by the server, not only by the agent: it is refused when the deployment
is admin-only, has no deadline, the deadline has passed, `deferred_until` is in the past or
after the deadline. An accepted time is clamped to now plus the deployment's defer step
(default 240 minutes). A failed attempt returns to `pending` while attempts do not exceed the
deployment's retries. If the agent stopped during an install and cannot confirm the
outcome from inventory and the required health checks, it reports `failed` with
`interrupted: true`. That target stays failed for operator review; the retry
budget never causes an automatic re-run in this case.

A target can also be `cancelled` by the server when a deployment is pulled back from its outer
rings: a device that had been assigned it is told once through `cancel`, and widening the
deployment again puts the target back to `pending`.

#### Download before approval (prestage)

While a deployment waits for approval it has no targets. With pre-download on (the
default; per deployment `pre_download`, tenant default in the general patch settings),
every device its requested scope covers is a provisional target, and an agent that sends
`"prestage_capable": true` on its sync receives a signed ticket in `prestage` whose
`operation` is `"prestage"`: the package's hash and size, the bandwidth cap, no approval
evidence, valid for 14 days. It authorises a download and a hash check, nothing else.
The agent fetches the payload exactly as for an install (vendor first; the server does
not host it; same bandwidth cap, metered-connection hold and disk/battery preflight) and
keeps it in its staging store as `prestaged`. `VerifyTicket`, the gate of every install,
repair and rollback path (the admin trigger, "Install now", the deadline, the command
channel), refuses a prestage ticket; the server's install check needs an active
deployment's target besides. Progress is reported on its own list, never as a target:

```json
"prestaged": [ { "deployment_id": "d-1", "package_id": "pkg-1", "state": "downloaded",
                 "bytes_done": 4096, "bytes_total": 4096, "ticket_id": "..." } ]
```

(`downloading`, `downloaded`, `failed`). On approval the devices in the approved scope
keep their payload: the install ticket for the same deployment and hash (the `update`
command, or `tickets` on a sync) turns the item into an ordinary assignment, the agent
re-hashes the payload it holds instead of downloading it again, and installs it under
the deployment's delivery policy. A device outside the approved scope, and every device
of a deployment that is rejected, cancelled or superseded, or whose package is withdrawn
or blocked, is told once in `discard_prestage` (and again if it still reports the item);
the agent deletes only items still held under a prestage ticket. The agent also drops a
pre-download whose ticket is older than 14 days.

#### Live permission to start a patch

After checking its signed ticket, payload, and local install policy, the agent sends
`POST /api/agent/v1/patch/install-check` with `deployment_id` and `package_id`. The
server uses the device certificate to identify the assignment and returns an
uncacheable `{"allowed":true}` only if the workspace is not halted, the deployment
is active, and the device's assignment and package are eligible. The same check
applies to user, administrator and deadline starts, including repair and rollback.

A denial, an unavailable control plane or a server without this endpoint means
the agent cannot start. It retains the staged payload without consuming an install
retry. A halt or pause does not recall permission already issued for an install
start or interrupt a running installer. Upgrade the server before agents; older
agents that do not make this check are not covered by the staged-install safeguard.
An air-gapped agent can use its local control plane without internet access.

#### Reboot policy

When the tenant has set a reboot policy, the response carries `reboot_policy`:
`{ "mode": "never" | "window" | "deferrable", "max_deferrals", "max_defer_hours",
"defer_step_minutes", "window_start", "window_end", "countdown_minutes" }` (window times are
UTC `HH:MM`; absent fields are zero). It is not in the signed ticket: it is a tenant setting,
not part of what an approver signed off. A device that receives none follows each ticket's own
`reboot_policy`; a ticket whose `reboot_policy` is `never` is never restarted by the tenant
policy either. Under `deferrable` the agent asks the user (Windows: the session message box the
install prompt uses), counts each "later" as a deferral of one step, and once `max_deferrals`
or `max_defer_hours` (from when the restart became pending) is used up restarts in the window,
or at once without one, after `countdown_minutes`. No answer is neither consent nor a
deferral.

While a restart is pending the request carries `reboot_pending: true` and, from agents that
know the policy, `reboot_pending_since` (RFC 3339), `reboot_deferrals` and `reboot_forced_at`
(when a restart was scheduled). The server keeps them for the device page and clears them when
the device reports no restart pending.

#### Patch signing key rotation

The sync request may carry `lenient_tickets: true` when this agent accepts a ticket field it does not know. Agents that omit it are sent the ticket shape from main: no `kind`, `keep_apps_open`, `health_checks`, window days, window timezone, or restart flags. A repair is not signed for them.

The sync request may carry `key_rotation_seq` (the last rotation the device applied, 0 if
none) and the response may carry `key_rotations`: up to 8 `SignedPatchKeyRotation`
(`doc`, `signature`, `signer_key_id`) with a higher sequence, in ascending order. Enrollment
also returns `patch_key_seq`, the sequence the delivered `patch_signing_keys` already reflect,
so a new device is not sent history it cannot verify.

`doc` is the exact JSON the server signed: `v` (1), `seq`, `issued_at`, `not_after` (zero for
no bound), `add_keys` (raw 32-byte Ed25519 keys), `revoke_key_ids` and `reason`. The signature
is Ed25519 over the context `dssone-patch-key-rotation-v1\x00` followed by `doc`, so a ticket
or manifest signature can never verify as a rotation. The device applies documents in slice
order, before any re-issued ticket in the same response, and stops at the first failure. A
document is applied only if a currently pinned key whose id equals `signer_key_id` signed it,
`seq` equals the last applied sequence plus one (no skipping or replay), it is inside its
validity window (`issued_at` at most 5 minutes ahead), at most 8 keys are added, at most 16 are
pinned afterwards, and at least one key remains. The device persists the new keys and sequence
before using them. A refused document leaves the keys unchanged and the sync continues.

#### Patch signing key bootstrap

A device that enrolled while the patch control plane was off pins no patch key, so it can
never verify a rotation. Such a device sends `no_patch_keys: true` on its sync; the response
then may carry `key_bootstrap`: a `SignedPatchKeyBootstrap` (`doc`, `signature`). `doc` is the
exact JSON the server signed: `v` (1), `purpose` (`"patch-key-bootstrap"`), `tenant_id`,
`device_id`, `seq` (the rotation sequence the keys already reflect), `issued_at` and `keys`
(raw 32-byte Ed25519 keys, the same set enrollment would deliver now). The signature is by the
tenant's **policy-bundle** signing key, the one the device pinned at enrollment, Ed25519 over
`dssone-patch-key-bootstrap-v1\x00` followed by `doc`. The server signs it with the tenant's
active bundle key and sends none when the tenant has no such key; `key_rotations` in the same
response then start after the bootstrap's `seq`.

The device applies it only while it pins **no** patch key (once any is pinned, a bootstrap is
refused and only rotations change the set), and only if: the signature verifies under its
pinned bundle key; `tenant_id` and `device_id` are its own (from its certificate and
identity); `issued_at` is no more than 24 hours old and at most 5 minutes ahead; `seq` is not
below its own `patch_key_seq`; and there are 1 to 16 well-formed keys. It persists the keys and
adopts `seq` as `patch_key_seq` before using them, and applies the bootstrap before any rotation
or ticket in the same response. Older servers ignore `no_patch_keys`; older agents never send
it and are never sent a bootstrap.

An administrator can ask staged devices to install now (`POST
/api/v1/patch/deployments/{id}/install`). That queues an `install_staged` command only for
targets already in `staged` or `deferred`; it never installs anything that is not staged.

### Scripts: `script`

An administrator's script reaches a device as `kind: "script"`, whose payload is a
`protocol.SignedScriptJob`: the job and an Ed25519 signature by the tenant key the agent pinned
at enrolment, over `"dssone-script-job:v1\n"` followed by the payload bytes. The agent runs
nothing that does not verify, names another device, is outside its `issued_at`..`expires_at`
lifetime (at most seven days), or carries a `run_id` it has already run (the ledger lives in
`<data dir>/scripts/ran.json` and is written before the script starts). A per-user install
refuses every job unless the job says the workspace allows it (`allow_user_install`).

The job names the shell (`powershell` on Windows only, started by full path with
`-NoProfile -NonInteractive -ExecutionPolicy Bypass`; `bash` and `zsh` elsewhere, without
startup files), a per-step timeout of 5 seconds to an hour, and a mode:

- `run`: one script;
- `detect_fix`: detect, then fix only when detect exits 1 (0 means compliant);
- `dry_run`: detect alone. The job carries no fix, and one that did would be refused.

Scripts run one at a time under the agent's own account, in a fresh directory under the data
directory, with a minimal environment; stdout is kept to 16 KB and stderr to 4 KB per step. The
answer is a `protocol.ScriptResult` with one step (`script`) or two (`detect`, `fix`), each with
its exit code, output, duration and whether it timed out or was cut. A refusal is the command's
`error`. The server moves the output onto the run's target row and clears the command row's
copy, so the workspace's output retention applies in one place.


## 8. Other agent endpoints and the ops document

Besides the endpoints in section 2, an enrolled agent uses these, all over the same mTLS
listener under `/api/agent/v1`, with the device taken from the client certificate:

| Endpoint | Purpose |
| --- | --- |
| `GET /ops`, `POST /ops/isolation` | The signed ops settings document (below); the agent's report of what it did about an isolation order (applied, failed, released offline, expired). |
| `POST /certificate/renew`, `POST /certificate/recover` | Certificate renewal (a new key pair each time) and recovery. |
| `POST /identity/reidentify` | A cloned or VDI machine asking for its own identity. |
| `GET /exceptions`, `POST /false-positives` | The device's signed exceptions document (temporary authorisations); a person's false-positive report from the device. |
| `GET /file-keys` | The workspace keys the encrypt verdict uses. |
| `POST /fim`, `POST /tamper` | The daily file-integrity roll-up; tamper reports. |
| `POST /host-report` | Local administrators and launches (app control); listening ports and connections on servers (dependency mapping). |
| `POST /neighbors`, `POST /network-scan` | Passive neighbour tables, and the results of an active scan by a designated scanner. |
| `POST /baseline` | Configuration baseline results and remediation outcomes. |
| `GET /vuln-catalogue`, `POST /vuln-findings` | The signed vulnerability catalogue; findings matched on the device. |
| `POST /patch/sync`, `POST /patch/install-check`, `POST /patch/download`, `GET /patch/content/{deployment}/{package}`, `GET /patch/relay-object/...` | Patch target states, the live permission to start an install, download grants and content. |
| `GET /patch/catalogue`, `POST /patch/catalogue/request` | The self-service catalogue, and a person's request for an available app. |
| `GET /update/{version}/{file}` | Signed agent self-update binaries. |
| `POST /remote/{id}/signal`, `/ice`, `/state` | Remote session signalling. |

### The signed ops settings document

`GET /ops` returns `SignedOpsSettings`: a JSON document signed with the tenant key the
agent pinned at enrolment (context prefix `dssone-ops-settings:v1`). The agent applies
nothing from it that does not verify. Fields added through 2026-12:

| Field | Meaning |
| --- | --- |
| `capabilities` | Which optional capabilities the owner switched on (for example `network_scan`). |
| `isolation` | The isolation order, and what stays reachable. |
| `fim` | File-integrity watch settings. |
| `app_control` | Mode (`audit`, `enforce`, `learning`), list kind (block or allow), rules (`sha256`, `path`, `name`, `publisher`; block or allow), and the Windows native policy choice (AppLocker or WDAC). |
| `relay` | This device's role as a patch relay or gateway, its port and cache. |
| `network_scan` | Present only on a device designated as a scanner: subnets, limits and interval. |
| `wufb` | Windows Update for Business deferrals for this device's ring. |
| `baseline` | The configuration baseline rules to evaluate, and approved remediations. |
| `context` | Facts for policy context conditions: site, country, user risk bands, compliance flags (`disk_encryption`, `agent_healthy`, `os_patched`). |
| `host_report` | Whether to send local administrators, launches and network listeners, and how often. |
| `distribution` | This device's region: its object store and relays (used when a grant names no site relay or mirror; every byte is still checked against the signed patch ticket). |

### Event fields added in December 2026

Besides the schema 2 envelope fields above, events can carry `true_type` and `disguised`
(the file's real type, and whether its name claims another), `context` (the time, network,
location and owner facts the verdict was decided in, so the simulator replays it the same
way), print fields (`print_pages`, `print_virtual`, `print_stamped`), and the
`file_transfer` channel. Events from older agents lack them and replay as unknown.
