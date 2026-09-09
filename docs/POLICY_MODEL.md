# Policy model

## 1. Shape

A policy is a named, versioned, tenant-scoped rule with a condition tree and an action.

```yaml
id: pol_01HZ...
name: Block Aadhaar to removable media
enabled: true
severity: high
order: 100                 # lower runs first; ties broken by id

match:
  all:
    - channel: [usb, optical, mtp]
    - data:
        detector: aadhaar
        min_count: 1
        min_confidence: 0.8
    - not:
        subject:
          groups: ["kyc-operations"]

action:
  verdict: block
  notify_user: true
  message: "Aadhaar data cannot be copied to removable media (POL-USB-003)."
  create_incident: true
  capture_evidence: redacted      # none | redacted | full  (tenant-gated)

exceptions:
  - subject: {users: ["compliance-officer@bank.example"]}
    expires: 2026-12-31T00:00:00Z
    ticket: "GRC-4471"
```

## 2. Condition dimensions

| Dimension | Examples |
| --- | --- |
| `channel` | usb, print, clipboard, browser_upload, email, cloud_sync, network_share, archive, screenshot |
| `data` | detector id, label, min count, min confidence, exact-match set, fingerprint id |
| `subject` | user, group (from AD/IdP), department, risk tier |
| `device` | device id, tag, OS, posture (encrypted, compliant), on/off corporate network |
| `application` | process name, publisher, signature, browser + tab origin |
| `destination` | USB VID/PID, printer, domain, mail recipient domain, share UNC path |
| `context` | time of day, volume in window ("> 50 files in 5 min"), user tenure |

## 3. Evaluation

Deterministic, on the endpoint, against the cached bundle.

```text
Event ─► candidate policies (indexed by channel, cheap pre-filter)
      ─► evaluate in `order`
      ─► first policy whose condition matches AND has no applicable
         exception produces the verdict
      ─► if none match: default verdict (tenant setting, default = allow+log)
```

**First match wins**, rather than most-severe-wins. It is easier to reason about, easier to
debug in front of a customer, and makes exceptions behave the way admins expect. The cost
is that ordering matters, so the console must show effective order and provide a simulator.

### Non-negotiable tooling

- **Simulate before save.** Given a proposed policy, replay the last N days of that
  tenant's events and report what it *would* have blocked. Nobody enables blocking without
  this, and building it late means rebuilding the evaluator to be replayable.
- **Explain a verdict.** Every event records the policy id, version, and the specific
  conditions that matched. "Why was I blocked?" must be answerable in one click.

## 4. Verdicts

| Verdict | Endpoint behaviour |
| --- | --- |
| `allow` | Permit silently |
| `log` | Permit, record event |
| `warn` | Permit, show a dismissible notification, record |
| `justify` | Prompt for a business reason; permit on submission, record reason |
| `approve` | Hold the operation pending an approver's decision (with a timeout ⇒ deny) |
| `block` | Deny the operation, notify user, record |
| `quarantine` | Deny, move file to encrypted local quarantine, record |
| `encrypt` | Permit, but write the payload encrypted to the destination |

`justify` is the most commercially valuable verdict and the one most products do badly.
It gives the customer enforcement without the help-desk load of hard blocking, and it
generates exactly the audit trail a DPDP/RBI auditor wants.

## 5. Distribution

Policies are compiled server-side into a signed **bundle** per device-group, versioned
monotonically:

```text
Author (console) ─► validate ─► compile ─► sign (Ed25519) ─► publish
                                                                │
     agent long-poll / push ◄───────────────────────────────────┘
                    │
                    ├─ verify signature against pinned key
                    ├─ reject if version < current (anti-rollback)
                    ├─ stage, self-test against built-in fixtures
                    └─ atomically swap; keep previous bundle for rollback
```

Compilation resolves group membership, prunes rules irrelevant to the device's OS and
licensed channels, and pre-builds detector automata. Bundle size is capped at 5 MB at
publish time — a tenant with runaway policy count should get a clear error rather than a
fleet-wide bandwidth incident.

### Details the implementation pinned down

- **Signing keys are per tenant and separate from the issuing CA.** One key serving two
  protocols means a weakness in either forges for both, and the two rotate on very
  different schedules. The agent receives the Ed25519 public key in its enrollment
  response — over a connection the enrollment token authenticated — and pins it.
- **Sign what you store; store what you signed.** The signature covers a `payload` byte
  string that is stored verbatim, never a re-serialisation of the struct. Verifying by
  re-marshalling would mean a field reordering, a new optional field, or a different Go
  version silently invalidating every signature in the fleet. Same reasoning as
  `audit_log.detail` being `text` rather than `jsonb`.
- **Versions are monotonic per tenant, not per device group.** This one is not obvious:
  agents reject any bundle older than the one they hold, to stop a stale bundle being
  replayed at them. With a per-group counter, moving a device from a busy group to a quiet
  one hands it a *lower* number than it already has — and its own anti-rollback check then
  refuses every bundle that follows, permanently. A tenant-wide counter stays meaningful
  wherever the device is.
- **The version is signed inside the payload and carried outside it**, and verification
  requires the two to agree. Editing the envelope to look newer than it is gets caught.
- **A group with no bundle falls back to the tenant-wide one.** Sending nothing to a device
  means it enforces nothing.
- **Nothing newer returns 204, not an empty bundle.** The agent keeps enforcing what it
  holds; a poll timeout must never disarm an endpoint.

### Long-poll cost

`GET /api/agent/v1/policy?since=N` holds for five minutes (configurable, for deployments
behind load balancers that cap idle connections). Detection runs as **one poller per
replica** that queries for changed bundles and fans out to local waiters — a fleet of
fifty thousand held connections costs one query every two seconds, not fifty thousand.
Going through the database rather than an in-process signal is what makes a publish on one
replica wake agents connected to another.
