# Architecture

## 1. Scope

Dataspace One is one platform with three modules: Endpoint, endpoint DLP, and the
Patcher (see [ADR-0013](adr/0013-dssone-naming.md) and
[ADR-0018](adr/0018-three-modules.md)). Endpoint is the agent, inventory, grouping,
device identity and posture. It is not an MDM. In scope for the DLP module:

- Discovering and classifying sensitive data at rest on managed endpoints and file shares
- Observing and (later) controlling data movement over USB, file copy, clipboard, print,
  browser upload, email client, cloud sync clients, and network shares
- Turning violations into incidents, and incidents into compliance evidence

**Explicitly not in scope**, so we stop pretending they're "later" features:

- Network DLP / inline proxy / CASB. Different product, different sales motion.
- Server-side data discovery in databases and object storage (this is DSPM; it shares the
  detection engine but nothing else, and it is a separate milestone).
- Email gateway integration (MTA-level). We inspect at the endpoint mail client, not in
  transit.
- Mobile endpoints.
- Building an MDM/UEM: enrollment profiles, lock/wipe, and an app store of our own.
  Endpoint management on this platform is the agent we already ship (inventory, grouping,
  device and USB identity, posture, remote diagnostics). Jamf and Intune stay the systems
  that enrol and lock a machine. Deploy the agent through the customer's MDM, and read
  posture from it. Do not duplicate what those products already do well.
- Ad-hoc fleet query in the osquery shape, YARA/IoC malware scanning, and
  discovery of machines with no agent. Vulnerability assessment of *this*
  machine is in scope: `dssone-agent` matches installed software to a signed
  catalogue (see [ENTERPRISE_PLATFORM.md](ENTERPRISE_PLATFORM.md) item 20).
  It does not scan the network. Patch deployment is the Patch module on the
  same agent, UNVERIFIED on real infrastructure
  ([features/08](features/08-vulnerability-patch-management.md)). The collector
  framework in `internal/agent/collectors` is the right foundation for a
  future query — one interface, per-OS implementations — but today it only
  feeds the decision loop. Not started.

## 2. Deployment models

One codebase, one agent, three modules (Endpoint, DLP and the Patcher), two topologies. The
only thing that varies is where the control plane runs and who operates it. The licence
file still grants `dlp` and `patcher`.

```text
        SaaS EDITION                          PRIVATE EDITION
        (Dataspace-operated)                  (customer data centre)

  ┌───────────────────────────┐          ┌───────────────────────────┐
  │  Dataspace One Cloud      │          │  Dataspace One Platform   │
  │  multi-tenant control     │          │  single-tenant control    │
  │  plane                    │          │  plane, same images       │
  └─────────────┬─────────────┘          └─────────────┬─────────────┘
                │ mTLS, public internet                │ mTLS, private network
    ┌───────────┼───────────┐              ┌───────────┼───────────┐
    ▼           ▼           ▼              ▼           ▼           ▼
  Agent       Agent       Agent          Agent       Agent       Agent
```

The private edition is the *same containers* running with `-tenancy single` (a
`dssone-server` flag). It is not a fork. Any feature that cannot work single-tenant
(cross-tenant threat intel, shared fingerprint corpora) must degrade gracefully rather than
being compiled out.

The private edition ships BOTH products from the one image and the one agent: DLP, and the
Patcher when it is enabled (see `deploy/airgap`). There is one server (`dssone-server`),
one agent (`dssone-agent`) and one CLI (`dssonectl`). Naming rationale:
[ADR-0013](adr/0013-dssone-naming.md). **UNVERIFIED:** the merged private-edition manifests
have not been run on real infrastructure; they are awaiting CI.

**Consequence for the code:** no service may assume it can reach the public internet, and
no service may assume more than one tenant exists. Both are enforced in tests.

## 3. Component map

```text
                        ┌──────────────────────────┐
                        │   Admin Console (React)  │
                        └────────────┬─────────────┘
                                     │ REST + SSE, session cookie
                        ┌────────────▼─────────────┐
                        │       API Gateway        │
                        │  authn, tenant resolve,  │
                        │  rate limit, audit tap   │
                        └────────────┬─────────────┘
                                     │
   ┌──────────┬──────────┬───────────┼───────────┬──────────┬──────────┐
   ▼          ▼          ▼           ▼           ▼          ▼          ▼
 Identity  Device     Policy      Incident   Discovery  Compliance  Reporting
 tenants   enroll     authoring   triage     jobs       controls    exports
 users     inventory  compile     workflow   inventory  evidence    scheduled
 RBAC      health     distribute  dedupe     data map   attestation
   │          │          │           │           │          │          │
   └──────────┴──────────┴─────┬─────┴───────────┴──────────┴──────────┘
                               │
                    ┌──────────▼──────────┐
                    │ Ingest (own role;   │
                    │ combined by default)│
                    │  auth, validate,    │
                    │  dedupe, enrich,    │
                    │  score              │
                    └──────────┬──────────┘
                               │
                               ▼
                          PostgreSQL                 Object store (fs default,
                    tenants, users, devices,         S3 optional)
                    policies, events (monthly        evidence, exports, reports,
                    partitions), incidents,          quarantine; optional log lake
                    audit, patch_*                   (off by default)
```

**What is shipped is PostgreSQL plus an object store; the lake is optional.** Events live
in PostgreSQL, partitioned by month ([ADR-0007](adr/0007-events-in-postgres-for-now.md),
partly superseded by [ADR-0014](adr/0014-storage-tiering-and-log-lake.md)). The object store
(`internal/objstore`) is a local directory by default and an S3-compatible service when
configured; evidence, quarantine and report classes have a key layout and a tenant wrapper
there. The log lake (gzip NDJSON in the object store, `mirror` or `tiered` mode) is off
unless `DLP_LAKE_ENABLED=true`. There is no message bus, and OpenSearch is still **not
built**: it would sit behind the `lake.Source` seam once the ADR-0014 triggers are hit. The
endpoint upload path for quarantined files is still deferred
([ADR-0004](adr/0004-agent-safety.md)). **UNVERIFIED:** none of the storage tier has been
compiled or run; it awaits CI. Do not read the design target in
[DATA_MODEL.md](DATA_MODEL.md) as a description of what runs.

The design intent is two independently scaled deployments, **API** (bursty, human-driven,
latency-sensitive) and **ingest** (steady, machine-driven, throughput-sensitive), so that a
console outage never stops event ingestion. `-role` now selects which surfaces a process
runs: `combined` (the single-box default) does everything in one process; `api` serves the
console only; `ingest` runs the agent mTLS listener and the event pipeline on their own and
can be scaled independently. The air-gap and production manifests ship the ingest tier as an
optional, profiles-gated service that is off by default, so the single-box deployment is
unchanged until an operator opts in. Object storage, `events` partitioning and the optional
log lake are built (Stage 3, UNVERIFIED); a search engine over the lake remains deferred.

The Patcher's control plane is folded into the same API role rather than being another
service: it stores its `patch_*` tables in the same PostgreSQL under forced row-level
security ([ADR-0010](adr/0010-patch-domain-on-postgres-rls.md)). It is on by default and
constructed whenever a sealer (`DLP_CA_KEK` or `DLP_KMS_*`) is configured; `-patch=false`
(`DLP_PATCH_ENABLED=false`) ships a DLP-only server. Package content goes to the object store
(`DLP_OBJECTSTORE_*`) or the on-premises fallback `DLP_PATCH_REPO_DIR` (`-patch-repo-dir`).
Approved package content lives on the object store under `tenants/<tenant>/patch/`; devices
download it through a presigned URL or, on the `fs` store, a stream over the agent mTLS port
(`DLP_PATCH_DOWNLOAD_MODE` = `auto|presigned|stream`, `DLP_PATCH_PRESIGN_TTL` = `1m`..`1h`,
default `10m`). The download grant is authorized and audited per device.
Signed bundles enter through `POST /api/v1/patch/bundles` (owner/admin, or an admin API key
with `patch:intake`; capped by `DLP_PATCH_MAX_BUNDLE_BYTES`, default 2 GiB): the Ed25519
signature is checked against the tenant's registered keys (`/api/v1/patch/keys`), payload
hashes and vendor signatures are re-verified (Authenticode for EXE; MSIX structural only,
recorded `unverified`; other formats `unverified`), and payloads are quarantined under the
tenant's `quarantine/patch/` object keys, which no download path serves, until approval copies
them to `patch/`. Scratch extraction uses `DLP_PATCH_QUARANTINE_DIR`; extra code-signing roots
come from `DLP_PATCH_VENDOR_ROOTS_FILE`; `DLP_PATCH_REQUIRE_VENDOR_SIGNATURE=true` refuses
invalid/unsigned payloads.
Delivery is two-phase ([ADR-0015](adr/0015-patch-distribution-and-two-phase-install.md)): a
dispatcher assigns pending targets over the command channel with a signed ticket, the agent
downloads and stages the package (`staged`), and installs on an administrator trigger
(`POST /api/v1/patch/deployments/{id}/install`), an end-user Install/Defer answer (Windows
prompt only) or the deadline. State is persisted on `patch_targets`, and the agent reports
through `POST /api/agent/v1/patch/sync`.
**UNVERIFIED** on real infrastructure.

## 4. Agent architecture

```text
┌──────────────────────────────────────────────────────────────────┐
│                      dssone-agent (user mode)                    │
│                                                                  │
│  ┌────────────────────────────────────────────────────────────┐  │
│  │ COLLECTORS (per-OS, behind one Go interface)               │  │
│  │  file · usb · clipboard · print · process · browser · net  │  │
│  └───────────────────────────┬────────────────────────────────┘  │
│                              │ Event                             │
│  ┌───────────────────────────▼────────────────────────────────┐  │
│  │ DECISION LOOP                                              │  │
│  │   1. cheap filters (path/ext/size/known-hash allowlist)    │  │
│  │   2. content inspection → detection engine                 │  │
│  │   3. classification (label resolution)                     │  │
│  │   4. policy evaluation against cached bundle               │  │
│  │   5. risk score                                            │  │
│  │   6. verdict: allow | warn | justify | block | quarantine  │  │
│  └───────────────────────────┬────────────────────────────────┘  │
│                              │                                   │
│  ┌───────────────┬───────────┴───────────┬──────────────────┐    │
│  │ POLICY CACHE  │  ENFORCEMENT           │  SPOOL           │    │
│  │ signed bundle │  (calls into OS shim)  │  disk-backed,    │    │
│  │ on disk       │                        │  encrypted, FIFO │    │
│  └───────────────┴────────────────────────┴────────┬─────────┘    │
│                                                    │ async        │
└────────────────────────────────────────────────────┼──────────────┘
                                                     │ mTLS
┌────────────────────────────────────────────────────┼──────────────┐
│  OS ENFORCEMENT SHIM (privileged, minimal, slow to change)        │
│   Windows: minifilter driver + WFP callout + WinAPI hooks         │
│   macOS:   Endpoint Security system extension                     │
│   Linux:   fanotify FAN_OPEN_PERM / eBPF LSM                      │
└───────────────────────────────────────────────────────────────────┘
```

### The split that matters

The **shim is dumb and the user-mode agent is smart.** The shim knows how to intercept an
operation, hand it to user mode, and apply a returned verdict with a hard timeout and a
fail-open default. It contains no policy logic, no regexes, and no parsers. All of that
lives in a user-mode process that can crash and restart without taking the machine down.

This is the single most important structural decision in the product, because the failure
mode we cannot survive commercially is bricking a bank's fleet. See
[adr/0004-agent-safety.md](adr/0004-agent-safety.md).

### Verdict latency budget

Blocking interception sits in the path of user I/O. Budget, measured at the shim:

| Path | Budget | Behaviour on exceed |
| --- | --- | --- |
| Allowlisted / cheap-filter hit | 1 ms | — |
| Cached verdict (same file hash + channel + policy version) | 5 ms | — |
| Full content inspection, file < 10 MB | 200 ms | — |
| Full content inspection, file ≥ 10 MB | 2 s | fail open, flag for async review |
| Shim → user-mode round trip, any cause | 5 s hard timeout | **fail open**, log, increment health counter |

Fail-open is a deliberate commercial choice, configurable per policy for customers who
demand fail-closed. Default is open. A DLP product that stops work when it gets confused
gets uninstalled.

Status (UNVERIFIED: written without a Go toolchain, never compiled or run): Linux
user-mode enforcement is built on fanotify permission events, with a hard watchdog that
always allows at 4.5 s, inside the 5 s budget above; see
[ENFORCEMENT_LINUX.md](ENFORCEMENT_LINUX.md). Per-policy fail-closed
(`policy.Action.FailClosed`) is built in the agent and the policy model and denies only when
the 2 s decision budget expires for an applicable policy; the console warning for enabling
it is deferred.

## 5. Data flow, and what leaves the endpoint

```text
File content ──────► stays on endpoint. Always. No exceptions in the default config.
       │
       ├─► detection matches ──► type + count + confidence + offset ──┐
       ├─► content hash (SHA-256, and fuzzy hash for fingerprinting) ─┤
       ├─► file metadata (path, size, mtime, owner, extension) ───────┤
       └─► classification label ──────────────────────────────────────┤
                                                                      ▼
                                                              Event to server
```

Redacted match *evidence* (e.g. `XXXX-XXXX-1234`, ±32 chars of context) is transmitted only
when the tenant explicitly enables it per policy, because incident triage is nearly
impossible without some evidence and some customers will never permit it. It is stored
encrypted with a tenant-held key in the private edition. This is a first-class setting,
not a hidden flag — regulators ask about it.

## 6. Trust boundaries

The summary below is the design intent. The full threat model -- STRIDE per
component, where each mitigation lives in code, and the risks accepted -- is
[THREAT_MODEL.md](THREAT_MODEL.md), which is kept current with the code.

| Boundary | Threat | Control |
| --- | --- | --- |
| Agent ↔ control plane | Impersonation, replay | mTLS with per-device certs issued at enrollment; short-lived, auto-rotated |
| Policy bundle | Tampering to disable protection | Ed25519-signed bundles, verified by pinned key in the agent; monotonic version counter to block rollback |
| Local user ↔ agent | Privileged user disables protection | Tamper protection: service/driver ACLs, uninstall password, self-heal watchdog, alert on stop. A local admin can *always* win eventually; the goal is that they cannot do it silently. |
| Tenant ↔ tenant | Data leakage across tenants | Row-level security in Postgres (tenant-scoped indices if OpenSearch is ever adopted; not built today), tenant ID derived from auth context only — **never** from a request parameter |
| Console user ↔ data | Over-broad access to sensitive evidence | RBAC with a separate "may view match evidence" permission, distinct from incident triage |

## 7. Scaling targets (v1)

Design to these numbers; do not over-engineer past them.

- 50,000 endpoints per tenant, 500 tenants
- 20 events/endpoint/hour steady state, 200/hour burst
- p99 ingest latency (agent send → searchable) under 30 s
- Agent: < 2% average CPU of one core, < 250 MB RSS, < 100 MB/day uplink
- Policy bundle: < 5 MB, distributed to a full fleet within 15 minutes

The agent resource ceiling is a hard product requirement, not a goal. Endpoint agents get
ripped out for being slow far more often than for missing features.

The decision engine enforces the RSS half of it at admission: beyond its
concurrent-queue cap, the one unbounded quantity is concurrency (MaxInFlight
decisions, each holding up to the 8 MiB inspect budget plus its extracted
text). It therefore charges every in-flight decision its expected content
bytes against a process-wide cap (`verdict.DefaultMaxInflightBytes`, ~48 MiB
of raw content at the default inspect budget, headroom reserved for the
extracted text) and sheds requests that would exceed it — answered allow,
without a decision, counted into the `Overloaded` counter the heartbeat
reports, so the fleet sees engine shedding for memory exactly as it sees
queue saturation. Shedding fails open rather than letting the OOM killer
take the agent down, which would lose both protection and the telemetry
that would say so.

## 8. Stack

| Layer | Choice | Rationale |
| --- | --- | --- |
| Agent core | **Go** | Single static binary, trivial cross-compile, no runtime to deploy, good syscall access. Shares the detection and policy packages with the server verbatim. |
| OS shims | C/C++ (Windows minifilter), Swift/ObjC (macOS ES), C or eBPF (Linux) | No choice; these are kernel/framework APIs. Kept small deliberately. |
| Control plane | **Go** | Same language as agent ⇒ one detection engine, one policy evaluator, one set of wire types, one hiring pool. |
| Console | **React + TypeScript** (Vite) | Unremarkable and correct. |
| Relational store | **PostgreSQL** | Row-level security gives real tenant isolation at the database, not in application code. |
| Event store | **OpenSearch** *(deferred, not built; events are in PostgreSQL per ADR-0007)* | Apache-2.0 licence matters for the private edition; customers already run it (many run Wazuh, which is OpenSearch-backed). |
| Object store | Local directory by default, S3-compatible optional *(built, UNVERIFIED; ADR-0014; MinIO only as an opt-in example)* | |
| Queue | NATS JetStream *(deferred, not built)* | Runs as a single binary in the private edition; doesn't drag Kafka's operational weight into a customer data centre. |

See [adr/0001-language-and-stack.md](adr/0001-language-and-stack.md) for the arguments we
rejected, including Python.
