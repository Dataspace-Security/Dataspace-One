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
   ◄─┤ 201 { device_id, certificate, ca_chain, server_time,
   │        policy_bundle_version, config }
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
- Device certificates are short-lived (30 days) and renewed automatically at 50% of life
  over the same mTLS channel. A device that cannot renew for 60 days is quarantined in
  the console, not silently dropped.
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

The agent listener runs `ClientAuth: VerifyClientCertIfGiven` — enrolling agents have no
certificate yet — and every route except `/enroll` refuses to run without one. The
client-CA pool is rebuilt from the database on a two-minute timer and immediately when a
new tenant's CA is minted. It is never nil: a nil `ClientCAs` makes crypto/tls fall back
to the host's system root store, which would let any publicly trusted CA vouch for an
agent.

## 2. Steady-state operations

| Endpoint | Direction | Cadence | Purpose |
| --- | --- | --- | --- |
| `POST /heartbeat` | agent → server | 60 s (jittered ±20%) | Liveness, health counters, current bundle version, config hash |
| `GET /policy?since=<version>` | agent → server | long-poll, 5 min timeout | Fetch new bundle; server holds the connection until a new version exists or timeout |
| `POST /events` | agent → server | batched: 30 s or 100 events or 1 MB, whichever first | Event upload |
| `POST /verdicts/{id}` | agent → server | on demand | Result of an `approve`-verdict operation |
| `GET /commands` | agent → server | piggy-backed on heartbeat | Pending operator commands (scan now, collect diagnostics, update, uninstall) |
| `POST /discovery/{job}` | agent → server | per job | Discovery scan results |

Long-poll rather than websockets for policy: it survives every corporate proxy, needs no
sticky sessions, and 5-minute worst-case policy latency is well inside the 15-minute
distribution target.

## 3. Event envelope

```json
{
  "schema": 1,
  "event_id": "01HZ...",
  "device_id": "dev_01HZ...",
  "occurred_at": "2026-09-09T15:32:04.117Z",
  "sent_at": "2026-09-09T15:32:34.002Z",
  "channel": "usb",
  "operation": "file_copy",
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
  "classification": { "label": "RESTRICTED", "confidence": 0.94 },
  "matches": [ { "detector": "aadhaar", "count": 412, "confidence": 0.95 },
               { "detector": "in_bank_account", "count": 380, "confidence": 0.71 } ],
  "verdict": { "action": "block", "policy_id": "pol_01HZ...", "policy_version": 42 },
  "agent": { "version": "1.4.2", "bundle_version": 42 }
}
```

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
| `occurred_at` within 1 hour ahead / 30 days behind | Endpoint clocks drift; they do not drift by a year. The spool holds 7 days, so anything older is a broken clock or replayed traffic |
| Batch of at most 200 events, 4 MB | The protocol's own 100-event, 1 MB batching with headroom |

**Never** in this envelope: file contents, unredacted match values, full clipboard text.
Redacted evidence, when the tenant enables it, goes in a separate `evidence` field that is
encrypted client-side and stripped from all logs.

## 4. Offline behaviour

This is a contractual requirement, not best-effort.

```text
Server unreachable
   │
   ├─ Enforcement continues from the cached bundle. Unchanged. Indefinitely.
   ├─ Events append to an encrypted, size-capped, disk-backed FIFO spool
   │    · cap: 500 MB or 7 days, whichever first
   │    · on overflow: drop lowest-severity events first, never drop `block`
   │      events, and emit one "spool overflow" event when connectivity returns
   ├─ Backoff: 1s → 2s → … → 5 min, with jitter
   └─ On reconnect: drain oldest-first, rate-limited so a fleet returning from a
      network outage doesn't thundering-herd the ingest tier
```

A bundle older than `max_policy_age` (tenant setting, default 30 days) raises a device
health alert but **does not** disable enforcement.

## 5. Compatibility

- The server supports agents **two minor versions back**, minimum. Fleets do not upgrade
  atomically.
- Unknown JSON fields are ignored in both directions. New event fields are additive only;
  removing or retyping a field requires a `schema` bump.
- The bundle format carries its own version. An agent that receives a bundle it cannot
  parse keeps its current bundle and reports an error — it never falls back to no policy.
