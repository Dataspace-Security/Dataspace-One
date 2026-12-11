# Dataspace One

One platform, three modules: Endpoint, data-loss-prevention (DLP), and the Patcher.
One endpoint agent, one control plane, one CLI, two deployment models (multi-tenant SaaS
and customer-hosted private). The licence file still grants two keys, `dlp` and
`patcher`. Endpoint rides on the same agent. See
[docs/adr/0018-three-modules.md](docs/adr/0018-three-modules.md).

**Status:** unified DLP + Patcher platform (post-Phase-Z). The control plane (`dssone-server` on PostgreSQL with forced RLS), endpoint agent (`dssone-agent`), CLI (`dssonectl`), browser host, and console (`web/console`) build and pass all unit/console test suites. Live hardware/VM lab validation (Windows kernel minifilter & native collectors, Linux `fanotify`, macOS `.dmg`, and Postgres HA rehearsal) is tracked in [docs/verification-backlog.md](docs/verification-backlog.md) and [docs/features/patch-parity.md](docs/features/patch-parity.md).

## One platform, three modules

Dataspace One is sold a-la-carte, per endpoint: a tenant is entitled to features of the DLP
product and of the Patcher product, and each endpoint is assigned the features it should
run. Endpoint management (inventory, the agent, device identity, grouping, posture) is the
third module and uses that same assignment. It is not a third licence key. The effective
feature set for a device is resolved on the server and carried in the signed policy bundle,
so the agent cannot grant itself a feature. See
[ADR-0012](docs/adr/0012-per-endpoint-feature-entitlement.md) and
[ADR-0018](docs/adr/0018-three-modules.md).

- **Superadmin / platform plane.** `/api/v1/platform/*`, behind `platformAuthorized`,
  manages the product and feature catalogue and per-tenant entitlements. It is audited
  (`platform_audit`) and has per-feature kill switches (`feature_kill_switches`).
- **Topology.** Exactly one server, one agent and one CLI. The Patcher is not a separate
  deployment: its control plane is folded into `dssone-server`, its OS install engine into
  `dssone-agent`, and its operator verbs into `dssonectl patch keygen|build|inspect|send`.
  There are no separate patcher binaries.
- **Patch is on by default.** The patch control plane starts whenever a key sealer
  (`DLP_CA_KEK`) is configured. Set `-patch=false` (`DLP_PATCH_ENABLED=false`) for a
  DLP-only server. `-patch-repo-dir` (`DLP_PATCH_REPO_DIR`) is only where approved package
  binaries are kept when there is no object store.
- **Fail directions differ.** DLP fails open; patch fails safe. See
  [ADR-0011](docs/adr/0011-one-agent-two-capabilities.md).
- **Naming.** The `DLP_*` environment variables and the `dlp_*` database roles are kept
  as they are on purpose. See [ADR-0013](docs/adr/0013-dssone-naming.md).
- **Deferred:** the Phase-6 acquisition-zone Authenticode re-homing is not done; the
  Windows agent is unsigned (see Releases below and
  [ADR-0009](docs/adr/0009-build-integrity.md)).

Decision records for the merge:

| ADR | Decision |
| --- | --- |
| [0010](docs/adr/0010-patch-domain-on-postgres-rls.md) | Patch domain on PostgreSQL + forced RLS, folded into `dssone-server` |
| [0011](docs/adr/0011-one-agent-two-capabilities.md) | One agent, two capabilities: DLP fails open, patch fails safe |
| [0012](docs/adr/0012-per-endpoint-feature-entitlement.md) | Per-endpoint feature entitlement (a-la-carte commercial model) |
| [0013](docs/adr/0013-dssone-naming.md) | dssone naming: one server, one agent, one CLI |
| [0018](docs/adr/0018-three-modules.md) | Three modules (Endpoint, DLP, Patch) on that one agent |

## Start here

| Document | What it answers |
| --- | --- |
| [docs/USER_GUIDE.md](docs/USER_GUIDE.md) | What you can actually do with it today, written for an owner, analyst, auditor or employee rather than an engineer |
| [docs/SUPPORT_MATRIX.md](docs/SUPPORT_MATRIX.md) | What each channel does on Windows, macOS and Linux (enforce, monitor or absent), generated from `internal/capabilities` |
| [docs/help/](docs/help/) | One help page per console section, and signing in |
| [docs/INTEGRATION_MAP.md](docs/INTEGRATION_MAP.md) | How the pillars connect — one observation's full journey, and which pillars share which underlying data |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Component map, deployment models, trust boundaries, scaling targets |
| [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) | STRIDE threats per component, the mitigation in code for each, what is left, and the secure development lifecycle (SAST, DAST, fuzzing, pen test) |
| [docs/TESTING_GUIDE.md](docs/TESTING_GUIDE.md) | How to test each feature by hand, from setup to the expected result |
| [docs/DETECTION.md](docs/DETECTION.md) | How sensitive data is found and scored; the Indian-identifier detector set |
| [docs/POLICY_MODEL.md](docs/POLICY_MODEL.md) | Policy schema, evaluation order, conflict resolution |
| [docs/AGENT_PROTOCOL.md](docs/AGENT_PROTOCOL.md) | Agent ↔ control-plane wire contract, enrollment, offline behaviour |
| [docs/DATA_MODEL.md](docs/DATA_MODEL.md) | Postgres schema, tenant isolation, event store |
| [docs/AGENT.md](docs/AGENT.md) | Endpoint agent structure, Windows APIs used, and what is verified |
| [docs/ROADMAP.md](docs/ROADMAP.md) | Build order and what ships in each milestone |
| [docs/FEATURES.md](docs/FEATURES.md) | Index of every area (DLP, AI DLP, patching, connectors, approvals, reports, app control, servers, containers, privacy, identity, integrations, self-hosting, editions); [docs/features/](docs/features/) has one detailed file per area |
| [docs/PRD_GAP_AUDIT.md](docs/PRD_GAP_AUDIT.md) | The PRD audited against the code, and every item closed since, with its commit |
| [docs/PRODUCTION_CHECKLIST.md](docs/PRODUCTION_CHECKLIST.md) | Go-live for the SaaS: pre-deploy gates, every flag and variable with what breaks without it, keys, database roles, workers on many replicas, security posture, monitoring, known gaps, rollback |
| [docs/runbooks/](docs/runbooks/README.md) | What to do when it is already broken, and before something risky: the runbook index |
| [docs/deploy/](docs/deploy/README.md) | Putting the agent on a fleet; running the control plane yourself (Helm, appliance, sizing, key managers, regions, air-gap, proxies) |
| [docs/adr/](docs/adr/) | Decisions that are expensive to reverse, and why we made them |

## Repository layout

```text
cmd/
  dssone-server/        Control plane: serves the API role (DLP + Patcher)     working
  dssone-agent/         Endpoint agent: enroll, run, status (DLP + Patcher)    working
  dssonectl/            Operator/developer CLI, incl. `patch` verbs            working
  dssone-browser-host/  Relay: browser extension -> agent, spawned by browser  working
internal/patch/          Patch domain libraries (acquire, intel, msi, pdf)      working
internal/server/patch/   Patch control plane, folded into dssone-server         working
internal/agent/patch/    OS patch install engine, folded into dssone-agent      working
internal/agent/
  collector/         Observation types and the Collector interface
  collectors/        Per-platform watchers (Windows native + portable)
  decision/          Inspect -> classify -> evaluate -> verdict
  policycache/       Signed bundle verification and atomic swap
  spool/             Encrypted, bounded, disk-backed event queue
  client/            Agent side of the control-plane protocol
  discovery/         Scheduled scan for data at rest: rate-limited, resumable
  verdict/           User-mode half of the enforcement shim: fail-open by design
  browser/           Web channel: upload, paste and AI-prompt interception, fail-open
internal/
  detection/         Shared detection + classification engine (agent AND server)
  policy/            Policy model and evaluator
  protocol/          Wire types shared by agent and server
  server/store/      PostgreSQL layer, migrations, RLS tenant boundary
  server/tenancy/    Authenticated principal (user or device) → tenant
  server/api/        Console HTTP surface, auth middleware, read endpoints
  server/agentapi/   Agent mTLS surface: enroll, renew, heartbeat, policy
  server/enrollment/ Token redemption, certificate issuance, device auth
  server/bundle/     Policy compilation, signing, long-poll distribution
  server/ingest/     Event validation, dedupe, incident correlation
  server/risk/       Explainable additive risk scoring
  server/pki/        Per-tenant issuing CAs and signing keys, sealed at rest
  server/maintenance/ Background sweeps (device quarantine)
  server/oidc/       Per-tenant OpenID Connect sign-in
  server/simulate/   Replay stored events through a candidate policy
  server/auth/       Bearer credential → principal (dev shim for scripts)
  server/storetest/  Throwaway PostgreSQL for tests
  server/rollout/    Staged policy delivery and the enforcement kill switch
  server/dataset/    CSV upload to exact-match index, streamed and discarded
  server/siem/       Outbound event forwarding: CEF/syslog, signed webhooks, SSRF guard
  server/compliance/ Control frameworks evidenced by probes against live data
  server/retention/  Per-tenant deletion of data past its window, batched and audited
  server/deploykey/  Refuses to start under a key that cannot open what sealed the data
  server/preflight/  Post-restore check: schema, key, every sealed value, audit chain
  server/metrics/    Prometheus surface, hand-rolled; no tenant may appear in a label
  detection/corpus/  Labelled accuracy corpus and its measurement harness
  edm/               Exact data matching: the tenant's own records, never stored
web/console/         Admin console (React + TypeScript)                        working
web/extension/       Browser extension (MV3); DOM tested, not run in Chrome     partial
scripts/             Deterministic release build and its reproducibility check
.github/workflows/   CI and tagged release with provenance
deploy/              bootstrap.sql, dev compose, the control-plane image       working
deploy/airgap/       compose.yml + INSTALL.md for a disconnected host       working
deploy/helm/         Helm chart for the control plane (CI: lint + template)  working
deploy/appliance/    One-VM appliance: cloud-init + compose, WAL archiving  working
deploy/ansible/      Ansible role for the Linux agent                       working
docs/                Specification
```

Everything marked M1/M5 is scheduled, not written. The server binary runs the API role
with read endpoints and no identity provider yet. The agent runs end to end in monitor
mode; its Windows-native collectors compile and vet for `windows/amd64` and `windows/386`
on every `make lint` but have not been executed on Windows — see
[docs/AGENT.md](docs/AGENT.md#verification-status).

## Build and test

```bash
make build && make test
```

The tenant isolation suite needs a real PostgreSQL — RLS is a database feature and a mock
would prove nothing. Docker supplies one automatically (the Makefile finds the socket from
your Docker context), or point `DLP_TEST_DATABASE_URL` at a superuser database. Without
either, those tests **skip locally and fail in CI**: a tenant boundary that goes unverified
must not pass as a green build.

```bash
make test-isolation
```

The browser extension is a separate artefact with its own dependencies, so it has its own
suite. It loads the real content script into a real DOM and dispatches real events at it —
a file picked, text pasted, a prompt submitted — and asserts on what the page is left
looking like. It does not load the extension in Chrome; `web/extension/README.md` says
exactly where that line falls.

```bash
make extension-test
```

Try the detection engine against a file:

```bash
go run ./cmd/dssonectl scan path/to/file.txt
```

Measure detection accuracy against the labelled corpus. This is a release gate, not a
report — the same numbers are asserted by the test suite, and
[docs/DETECTION.md](docs/DETECTION.md) records where the residual false positives come
from:

```bash
make accuracy
```

## Releases

Release binaries are deterministic: the same commit produces the same bytes on any machine,
in any directory. That is what lets a customer or an auditor rebuild what we shipped and
compare, rather than take our word for it.

```bash
make release
```

```bash
make verify-reproducible
```

`verify-reproducible` builds twice from two different paths and fails if anything differs.
CI runs it on every change, because the commit that breaks reproducibility and the tag that
reveals it are usually weeks apart.

Tagged releases carry a signed SLSA provenance attestation. **The Windows agent is not
Authenticode-signed yet** — that needs an EV certificate with a months-long procurement
lead time. [ADR-0009](docs/adr/0009-build-integrity.md) explains the reasoning and lists
what is still missing.

## Upgrading

Migrations are forward-only and applied by the binary itself:

```bash
DLP_MIGRATE_DATABASE_URL=... dssone-server -migrate
```

Safe to run from more than one replica and safe to re-run: each migration is recorded in
`schema_migrations` and applied in its own transaction, so a failure leaves the database at
a known version rather than half-applied.

**Upgrades are tested against a populated database**, not just an empty one — see
`internal/server/store/upgrade_test.go`. Every test in this repository used to start from
nothing, where a `NOT NULL` column with no default, a check constraint existing rows
violate, or a foreign key revalidated against real data all pass happily. The suite now
builds a database at an early schema, puts events, devices, incidents and a real audit
chain in it, applies everything since, and then compares the resulting schema against a
freshly built one object by object. It found a live defect the first time it ran: the
backfill in `0009_triage.sql` had never done anything, in any deployment.

### After a restore

```bash
DLP_CA_KEK=... DLP_DATABASE_URL=... DLP_SYSTEM_DATABASE_URL=... dssone-server -verify
```

Checks and exits, non-zero on any failure, before anything reconnects:

```text
  ok       schema                 up to date
  ok       deployment key         matches this process
  FAILED   sealed values          1 of 2 will not open: bundle signing key for tenant 1111… (created 2026-09-12)
  ok       audit chain            25 row(s) across 1 tenant(s) verify
```

The **sealed values** check is the one nothing else covers. `pg_restore` will tell you the
rows are there; it cannot tell you they are *openable*. The startup key check opens a canary
written when the key was first recorded — so a deployment that has been through
`-accept-kek-change` has a canary that opens perfectly beside a CA sealed last year that
does not, and the control plane reports healthy while enrolment and policy distribution fail
with `internal error`. This walks every sealed column in the database and opens each one. It
prints counts and row labels, never plaintext.

It is also the honest answer to "do you test your backups". Restoration testing is an
explicit control in ISO 27001 A.8.13 and in the RBI framework, and "the service started" is
not evidence of much when the service starts happily against a database it cannot decrypt.
The Compliance Center reports the same thing continuously, per tenant, as `secrets_openable`.

**Plan a maintenance window sized by your `events` table.** `0018_composite_set_null.sql`
revalidates a foreign key on `events`, which takes an `ACCESS EXCLUSIVE` lock — reads and
writes to that table block for the duration, including agent event ingest. Measured at
**roughly 200 ms per 2 million rows** on a laptop, so on the order of ten seconds at 100
million. Agents spool and retry, so nothing is lost; the ingest tier simply pauses.

### What to back up

The database is not sufficient, and a backup that looks complete but is not is worse than an
obviously missing one.

| Back up | Where it lives | If you lose it |
| --- | --- | --- |
| The database | PostgreSQL | Everything |
| `DLP_CA_KEK`, or access to the KMS key | your secret store | Every sealed value is unrecoverable: tenant CAs must be re-minted, so **every agent re-enrols** |
| The licence file | wherever `-license` points | The private edition will not start |
| The content pack | wherever `-content` points | Endpoints fall back to built-in detectors |
| The agent listener's TLS certificate and key | `-agent-cert`, `-agent-key` | The fleet cannot connect until it is replaced |

**Do not keep the key in the same place as the dump.** A `pg_dump` beside the KEK that opens
it is one artefact, not two, and the whole point of sealing at rest is that somebody holding
the database does not hold the secrets. That is also why `-verify` exists: it is the only
thing that tells you the two halves you kept still fit together.

The deployment identity in the `deployment` table is restored with the database, so a
restore keeps its licence binding. A deployment rebuilt from scratch gets a new identity and
needs a re-issued licence.

## Installing on a disconnected host

The private edition is installed inside banks, often on a network with no route
anywhere. `make airgap-bundle` produces one tarball to carry across: the images, the
compose manifest, `bootstrap.sql`, and a checksum file covering every file inside.
[deploy/airgap/INSTALL.md](deploy/airgap/INSTALL.md) is the procedure.

Three properties make it an air-gap manifest rather than a compose file:

- **Images pinned by digest, `pull_policy: never`.** A tag is a name that has to be looked
  up, and there is nowhere to look it up. A missing image then fails at start, which an
  operator sees, instead of timing out against a registry, which looks like a hang.
- **Secrets are files, not environment.** `docker inspect` prints a container's environment
  to anyone in the docker group — in a bank, a team. The key that opens every tenant CA does
  not belong there, so the server reads `DLP_CA_KEK_FILE`; every `DLP_*` secret accepts the
  same `_FILE` suffix.
- **Migrations are their own container**, run to completion before the server starts. The
  schema is owned by `dlp_migrate`, a role the long-running server deliberately does not
  have, so folding them into startup would mean handing the server credentials it must not
  hold.

The image is `FROM scratch` over the binary that `build-release.sh` already produced and
`verify-reproducible.sh` already proved — packaged, not rebuilt, so the published checksums
still cover what is running. The cost is that there is no shell to `docker exec` into;
diagnostics are the log, the metrics listener, and `-verify`. That is also why the binary
has a `-health-check` flag: the container healthcheck has nothing else to call.

**`go test ./deploy` is the gate that matters here.** There is no container runtime in CI
and certainly not a customer's, so the manifests are checked against the binary textually:
every flag they pass must be one `cmd/dssone-server` declares, every `DLP_*` variable they set
must be one it reads, every image must carry a digest, the metrics port must stay on
loopback, and the server must never be handed the schema-owning role. A compose file that
sets `DLP_DB_URL` when the binary reads `DLP_DATABASE_URL` parses, starts, and silently
ignores the operator's database configuration — that is the failure this prevents.

**MinIO, OpenSearch and NATS are deliberately absent.** The roadmap line asked for all
three; none is referenced by a single line of Go. Events live in PostgreSQL
([ADR-0007](docs/adr/0007-events-in-postgres-for-now.md)) and there is no message bus. Object
storage is the server's own (local disk or any S3-compatible service; see "Object storage and
the log lake" below), not a separate MinIO deployment.
Shipping them would hand a bank three more services to patch, scan and get change-board
approval for, in aid of components that do not exist — and a test fails the build if one
is added back.

**Helm is built** (`deploy/helm/dssone`, December 2026): combined or split, the migrate Job
as a hook, values for small to 100k+ fleets. CI lints and renders it for every size; the
project has not yet installed it on a live cluster. See
[docs/deploy/helm.md](docs/deploy/helm.md), and [docs/deploy/appliance.md](docs/deploy/appliance.md)
for one VM.

## Enforcement: willing versus able

Two different questions, and until recently the product reported them as one.

```bash
curl -s .../api/v1/enforcement             # {"disabled": false}          — willing
curl -s .../api/v1/enforcement/capability  # {"in_enforce":6,"silent":2}  — able
```

The first is the kill switch (ADR-0004 §4): whether the deployment will apply verdicts at
all. The second is whether the endpoints *can*. Enforcement runs through a kernel shim, and
the agent **fails open** when nothing is attached — which is the right choice, because a DLP
product that wedges a bank's endpoints is worse than one that misses a copy.

The consequence is that a device set to enforce with no shim is indistinguishable in the
console from one that is enforcing. Same mode, same heartbeat, same green row. It blocks
nothing. The agent has always known — `verdict.Server.ShimAttached` computes it and the
heartbeat has carried `shim_healthy` since the protocol was written — and the handler
dropped the field, so nothing stored it and nothing could report it.

Three places now do:

- The **Devices** page shows `not blocking` against a device set to enforce with no shim,
  and a fleet notice naming the machines.
- The compliance probe `enforcement_capable` reports it as a gap. Its neighbour
  `enforcement_active` used to say *"agents in enforce mode apply verdicts"* on a page a
  compliance officer signs off; it knew the kill switch and nothing else, and now says so.
- The **rollout promoter** holds a ring whose enforce-mode devices are below 80% attached.
  A ring that blocked nothing has soaked without testing enforcement: no verdict was
  applied, so no verdict could have gone wrong, and the clean crash and timeout rates prove
  nothing. This is the gate `ShimAttached`'s comment has claimed to be since it was written.

Monitor mode is never counted as a failure to enforce — it has no driver by design, and
marking it a gap would put a permanent red row on every deployment in the milestone this
product currently ships.

## Running more than one

Every replica runs the same binary with the same flags. There is no leader election, no
coordinator, and no replica that is special — the control plane is stateless and every
background worker is safe to run everywhere at once.

That is a claim about concurrency, so it is tested as one:
`internal/server/store/concurrency_test.go` starts its workers on a barrier so they collide
on purpose, and asserts the invariant rather than the absence of an error.

| Concurrent operation | What makes it safe | Consequence if it were not |
| --- | --- | --- |
| Audit append | per-tenant advisory lock, plus `unique (tenant_id, seq)` | Two rows at one position; the chain verifies for neither |
| Bundle publish | per-tenant advisory lock, plus `unique (tenant_id, version)` | Two bundles claiming one version; agents reject the second as a rollback |
| Enrollment token redeem | one atomic `UPDATE` with the cap in its predicate | A leaked token mints more devices than it was issued for |
| Device enrollment | upsert on `(tenant_id, machine_id)` | One laptop, two rows, two licence seats, split history |
| Event ingest | `on conflict (tenant_id, event_id) do nothing` | An agent's retry becomes a duplicate incident |
| Compliance snapshot | `unique (tenant_id, taken_on)`, and the loser is *told* it lost | Two records of one day, or an error logged every midnight on every replica but one |
| Retention sweep | `for update skip locked` in the batch selection | Sweepers block behind each other instead of working in parallel |
| SIEM drain | a lease with a TTL, renewable by its holder | Every replica drains one cursor and the customer's collector is billed for the duplicates |
| Deployment identity | insert-if-absent; the loser re-reads and verifies | An identity that changes with whichever replica restarted last, and a bound licence that stops verifying |
| Clock high-water | `greatest(...)` in the `UPDATE` | A stale replica winds the licence clock backwards |
| Rollout promotion | `select ... for update` on the rollout row | Two promoters reading the same ring both write the same next value; every ring in between is skipped |
| Quarantine sweep | a plain `UPDATE ... where quarantined_at is null`, re-evaluated on a blocked writer | A device quarantined once per sweeper that raced to see it, inflating the report of what changed |
| Approval request filing | partial `unique (tenant_id, device_id, dedupe_key) where status = 'pending'`, targeted by `ON CONFLICT` | A retried prompt files one row per retry instead of one row per question, flooding the approver's queue |
| One-time code verification | `select ... for update` on the code's row before checking or incrementing attempts | Two concurrent guesses both read the same prior attempt count and only one increment survives, so the attempt cap stops bounding anything |
| Per-tenant ingest volume | `insert ... on conflict (key) do update` incrementing `attempts` in the same statement, one row per tenant | Two concurrent batches both read the same prior count and only one increment survives, so a tenant can push twice its configured budget through undetected |
| Service-account token revocation | `update ... where id = $1 and revoked_at is null` -- the guard, not just the `update` | Every racing caller reports success, which does not make the token any less revoked but makes "who actually revoked it" unattributable and masks a genuine double-rotation |

Each row of that table has a mutation behind it: the mechanism was removed and the test was
confirmed to fail. Two were instructive. Removing the audit lock does **not** corrupt the
chain — the unique constraint catches it — but 17 of 24 concurrent appends then *fail*, so
the lock is what makes auditing work rather than what makes it correct. And removing
`skip locked` from the retention sweep leaves every row deleted exactly once, because a
blocked `for update` re-reads its row and finds it gone; what it costs is parallelism, which
needed its own test to show.

Rollout promotion and the quarantine sweep got the same treatment. Removing `for update`
from the rollout promoter's row lock and firing `MaxRing + 1` concurrent advances at a fresh
rollout skips straight past several rings and leaves it short of complete, exactly the
defect the lock exists to prevent. The quarantine sweep carries no lock at all, deliberately
— removing its `where quarantined_at is null` predicate instead, and racing eight sweepers
over the same stale fleet, reliably double- and triple-counts devices, showing that the
predicate re-check on a blocked writer is what was doing the work all along.

The one thing that is *not* safe to run twice is `-rekey`, which is why it requires the
control plane to be stopped: a replica left running holds the old key in memory and keeps
sealing new rows with it.

## Object storage and the log lake

This tier is built and tested in CI (it was first written without a Go toolchain). Design and
trade-offs: `docs/adr/0014-storage-tiering-and-log-lake.md`.

`events` is partitioned by month. Evidence, reports and exports have an object store, a
local directory by default and an S3-compatible service when configured. An optional **log
lake** keeps a compressed (gzip NDJSON) copy of events there. Nothing below changes a
deployment that does not set it.

| Flag | Environment | Meaning |
| --- | --- | --- |
| `-objectstore-backend` | `DLP_OBJECTSTORE_BACKEND` | `fs` or `s3`; empty opens nothing |
| `-objectstore-dir` | `DLP_OBJECTSTORE_DIR` | Root of the fs store (default `/var/lib/dssone/objects`) |
| `-objectstore-s3-endpoint`, `-region`, `-bucket`, `-prefix`, `-path-style` | `DLP_OBJECTSTORE_S3_ENDPOINT`, `_REGION`, `_BUCKET`, `_PREFIX`, `_PATH_STYLE` | S3 target; an endpoint implies path-style |
| (none, by design) | `DLP_OBJECTSTORE_S3_ACCESS_KEY_ID`, `DLP_OBJECTSTORE_S3_SECRET_ACCESS_KEY` | Credentials; each also accepts a `_FILE` variant, and setting both is refused |
| `-lake-enabled` | `DLP_LAKE_ENABLED` | Turn the lake on; needs an object store; default off |
| `-lake-mode` | `DLP_LAKE_MODE` | `mirror` (default: Postgres unchanged, lake is a best-effort copy) or `tiered` (allow/log events go only to the lake and are not acknowledged until written) |
| `-lake-node-id` | `DLP_LAKE_NODE_ID` | Node name in lake object keys (default the hostname) |

In `tiered` mode, counts derived from the Postgres `events` table omit allow/log events.
The lake sink runs on the ingest tier, so give a separate `ingest` service the same settings
and a shared S3 store.

Lake API (owner, admin or auditor; the tenant always comes from the session):

| Method and path | Purpose |
| --- | --- |
| `GET /api/v1/lake/events` | Query a tenant's lake events by time range, with a continuation cursor |
| `GET /api/v1/lake/export` | Stream the matching events as an export (audited as `lake.exported`) |

Metrics: `dssone_lake_objects_written_total`, `dssone_lake_bytes_written_total`,
`dssone_lake_records_dropped_total`, `dssone_lake_flush_errors_total`, `dssone_lake_buffered_bytes`,
`dssone_retention_lake_objects_deleted_total`, `dssone_retention_partitions_dropped_total`.

Retention: besides `event_days`, each tenant has `lake_days` (default 365, 30 to 3650,
capped by plan). The sweep drops a monthly `events` partition when no row in it is still
inside its own tenant's window, auditing one `retention.partition_dropped` entry per tenant
that had rows, and deletes lake objects by UTC day (`retention.lake_swept`). The current
month is never dropped. `deploy/examples/compose.minio.yml` is an opt-in MinIO for trying
the S3 backend; it is not part of any default manifest.

## Running the control plane locally

```bash
make db-up
```

Then bootstrap the roles, migrate, and start the API. `bootstrap.sql` needs a superuser and
is a one-time step per database:

```bash
psql "postgres://postgres:postgres@127.0.0.1:5433/dlp" -f deploy/bootstrap.sql
```

```bash
DLP_MIGRATE_DATABASE_URL="postgres://dlp_migrate:change-me-in-production@127.0.0.1:5433/dlp?sslmode=disable" go run ./cmd/dssone-server -migrate
```

```bash
DLP_DATABASE_URL="postgres://dlp_app:change-me-in-production@127.0.0.1:5433/dlp?sslmode=disable" DLP_SYSTEM_DATABASE_URL="postgres://dlp_system:change-me-in-production@127.0.0.1:5433/dlp?sslmode=disable" go run ./cmd/dssone-server -addr :8080
```

Started this way the server has no identity provider, so it serves `/healthz` and `/readyz`
and returns 401 everywhere else — deliberately, rather than serving tenant data to whoever
asks. `-dev-principal tenant-slug:email` with `DLP_DEV_TOKEN` set enables a single-token
development shim.

## Console

```bash
make console
```

Then start the server with `-console-dir web/console/dist`. It serves the built
single-page app with a content security policy that allows no inline script and no eval —
this origin holds a session cookie and renders file paths that come off an endpoint.

Sign-in exchanges a verified credential for an **httpOnly session cookie**; the console
never holds a token in JavaScript. Cookie-authenticated writes additionally require a
same-origin `Sec-Fetch-Site` or a matching `Origin`, so `SameSite=Lax` can stay (deep links
from email keep working) without leaving a CSRF hole. Bearer tokens skip that check — they
are never sent automatically, so there is nothing to forge.

### Single sign-on

Each tenant configures its own identity provider. Authorization Code with PKCE, `state`,
and `nonce`; the ID token is verified against the issuer's JWKS and must carry our client ID
as its audience.

```bash
curl -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"issuer":"https://login.microsoftonline.com/<tenant>/v2.0","client_id":"...","client_secret":"...","allowed_domains":["bank.example"]}' \
  https://dlp.example.com/api/v1/auth/oidc/config
```

Register `https://<your-host>/api/v1/auth/oidc/callback` as the redirect URI at the IdP, and
start the server with `-base-url https://<your-host>` so it builds the same URI.

The tenant is fixed **before** the redirect and carried in a sealed cookie, so nothing the
IdP returns can move a sign-in between tenants — see
[ADR-0008](docs/adr/0008-per-tenant-oidc.md). Roles come from our records, never from a
claim; an unknown user is refused unless the tenant enables just-in-time provisioning.

The console's sign-in page shows the right branded button ("Continue with Google",
"Continue with Microsoft") on its own — `oidc_provider` in `GET /api/v1/auth/methods` is a
hint derived from the issuer's hostname, never consulted by the sign-in flow itself. There
is no platform-wide social login: every tenant brings its own identity provider, the same
one it already trusts for everything else.

### Email one-time-code sign-in

A third way in, for a user who already has an account but whose organisation has not set up
SSO yet: a 6-digit code emailed on request, good for ten minutes, single-use. It never
creates an account. Off by default — set an SMTP relay to turn it on:

```
-smtp-host smtp.example.com -smtp-port 587 -smtp-from dlp@example.com
DLP_SMTP_USERNAME=... DLP_SMTP_PASSWORD=...
```

STARTTLS is required; there is no clear-text fallback, because the thing being emailed is a
credential. `email_otp` in `GET /api/v1/auth/methods` tells the console whether to offer the
tab.

Two colour decisions in the dashboard came out of running the palette validator rather than
eyeballing:

- **Risk bands use an ordinal single-hue ramp**, not the four status colours. Adjacent in
  one bar, `warning` and `serious` measure ΔE 13.6 — below the 15 normal-vision floor, so a
  fully sighted reader cannot reliably separate them.
- **Status colours are for badges**, where each one is paired with its text label. Colour
  never carries the meaning alone.

## Agent enrollment

The agent listener is a second port with its own TLS configuration, enabled by
`-agent-addr` plus a listener certificate. It needs `DLP_CA_KEK` — a base64 32-byte key
encryption key used to seal each tenant's CA private key at rest. Without it, enrollment
stays off: there is nowhere safe to keep a signing key, and sealing under a default would
be worse than not offering the feature.

```bash
DLP_CA_KEK="$(openssl rand -base64 32)" DLP_DATABASE_URL=... DLP_SYSTEM_DATABASE_URL=... go run ./cmd/dssone-server -addr :8080 -agent-addr :8443 -agent-cert agent.pem -agent-key agent-key.pem
```

**Generate the key once and keep it.** It seals every secret the platform holds at rest —
tenant CA private keys, bundle signing keys, EDM dataset salts, SIEM webhook secrets, IdP
client secrets — and there is no way to recover any of them without it. Back it up
wherever you back up the database, and separately from it.

The control plane records which key sealed the database and **refuses to start under a
different one**, naming both so the mismatch is obvious:

```text
DLP_CA_KEK does not match the key this database was sealed under
(database: de36989bf9c464dc, this process: f5b5d6eeafa6b9fd).
```

That refusal is the safe direction. Left to run, the wrong key would keep sealing new data
perfectly well — a tenant provisioned after the swap gets a CA under the new key — and the
database would end up half readable by one key and half by the other, with nothing
recording which. Before this check existed the process came up reporting healthy, issued
enrollment tokens, and failed a bundle publish with an opaque `internal error`.

### Rotating the key

A key policy that says "rotate annually" is satisfied by this, and it loses nothing:

```bash
# 1. Stop the control plane. A running replica still holds the old key.
# 2. Re-seal everything.
DLP_CA_KEK="$OLD" DLP_CA_KEK_NEXT="$NEW" dssone-server -rekey
# 3. Start with DLP_CA_KEK="$NEW", then confirm:
DLP_CA_KEK="$NEW" dssone-server -verify
```

Every sealed value is opened with the old key, re-sealed with the new one, and written back
with the canary **in a single transaction** — so a rotation that cannot complete leaves the
database entirely on the old key. The half-and-half state is the one that cannot be
recovered from: no single key opens it and no row records which is which.

Nothing is regenerated. The same CA private key, the same signing keys, the same salts,
wearing different encryption — so no agent re-enrols and no bundle is re-signed. Each
tenant's audit log records the rotation.

**Keep the old key until `-verify` passes.** It is the only way back if you revert.

### Customer-managed keys

A bank that wants the key in their own key manager rather than in a variable on our side
sets `DLP_KMS_*` instead of `DLP_CA_KEK`. Setting both is a hard error: a deployment has one
key, and picking silently between two is how a database ends up half-sealed under each.

```bash
DLP_KMS_ADDR=https://vault.bank.internal:8200   # required; enables managed keys
DLP_KMS_KEY=dlp-master                          # required; the Transit key name
DLP_KMS_MOUNT=transit                           # default "transit"
DLP_KMS_TOKEN_FILE=/vault/secrets/token         # or DLP_KMS_TOKEN
DLP_KMS_CA_CERT=/etc/ssl/bank-root.pem          # the bank's private CA
DLP_KMS_TIMEOUT=10s                             # per attempt
```

**Vault Transit by default; AWS KMS, Azure Key Vault / Managed HSM and Google Cloud KMS by
`DLP_KMS_BACKEND`.** Each is plain HTTPS with no SDK, which matters in a repository holding to
few direct dependencies and more in the air-gapped edition. There is deliberately no
in-process PKCS#11 provider (it needs cgo); put Vault in front of a PKCS#11-only HSM. None
has yet been run against a customer's live key. Settings and HSM paths:
[docs/deploy/HSM.md](docs/deploy/HSM.md).

**Envelope encryption, not direct.** Each value gets a fresh 32-byte data key; the key
manager only ever wraps and unwraps that. The plaintext of a CA private key never leaves the
process, so the customer's own KMS audit log does not become a transcript of every secret we
hold — which is the first thing their security team asks about.

**Nothing is cached.** Every open is a round trip. A cache of unwrapped data keys would be a
copy, in our memory, of exactly what the customer moved to a key manager to stop us holding;
it would also mean revoking our access in their KMS did nothing until a process restart.
Affordable because nothing here is hot: a CA key is opened at enrollment and renewal, a
signing key at publish, a salt at compile — roughly 170 unwraps a day for a 5,000-endpoint
fleet.

**A key manager that does not answer is never reported as a key mismatch.** With a local key
the two cannot come apart; with a managed key, a five-second Vault outage otherwise looks
exactly like a changed deployment key — and the remedy an operator reaches for when told
*that* is `-accept-kek-change`, which would abandon every secret in the database. Startup
probes the key manager *before* checking the deployment key, both refuse to proceed on an
outage, and `-accept-kek-change` is refused outright when the cause is a key manager that did
not answer. It is permission to accept a key that is genuinely lost, not permission to act on
a question nobody answered.

Moving an existing deployment on or off managed keys is the same `-rekey` as any rotation:

```bash
DLP_CA_KEK="$OLD" DLP_KMS_NEXT_ADDR=... DLP_KMS_NEXT_KEY=... dssone-server -rekey
```

Values sealed against a key manager carry a `DSKW` prefix, so a deployment pointed at the
wrong kind of key is told which way round it is rather than getting "could not open".

**Not yet run against a real HashiCorp Vault.** The client is tested against a stand-in
implementing the documented Transit contract — request shape, key-version markers, token
renewal, 4xx versus 5xx, TLS — and was driven end to end through enrollment, bundle
publishing, an outage and a rotation in both directions. That is not the same as having met
Vault itself, and this note stays until it has.

**Step 1 is not optional.** A replica left running holds the old key in memory and will keep
sealing new rows with it; a tenant provisioned during the rotation would get a CA the new
key cannot open. The rotation cannot detect that, which is why `-verify` is step 3.

If the original key is genuinely lost — so there is nothing to rotate *from* —
`-accept-kek-change` starts anyway and records that it happened. Everything sealed under the
old key stays unreadable: tenant CAs have to be re-minted, which means every agent re-enrols,
datasets re-uploaded and SIEM secrets re-entered. The Compliance Center reports a deployment
where this has happened as a gap, permanently. That is abandonment, not rotation, and the
two are deliberately different commands.

The flow, all of it covered by tests in `internal/server/agentapi`:

```text
console admin ──POST /api/v1/enrollment-tokens──► token (shown once)
                                                    │
installer ──POST /api/agent/v1/enroll {token, csr}──┘   no client cert
          ◄── device certificate + CA chain + bundle signing key to pin
                    │
agent ──mTLS──► /api/agent/v1/heartbeat        server answers renew_certificate
      ──mTLS──► /api/agent/v1/certificate/renew   at half life, on its own clock
      ──mTLS──► /api/agent/v1/policy?since=N    held open 5 min; 204 if current
      ──mTLS──► /api/agent/v1/events            batched; per-event acknowledgement
```

## Policy distribution

An admin publishes; every waiting agent in the group has the new bundle within seconds.

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/bundles/publish
```

Bundles are Ed25519-signed and verified against the key the agent pinned at enrollment, so
trust does not depend on the transport after that point. Versions are monotonic per tenant
and agents refuse anything not strictly newer than what they hold — see
[POLICY_MODEL.md §5](docs/POLICY_MODEL.md) for why the counter is tenant-wide rather than
per group, which is the non-obvious part.

## The one-paragraph version

Detection, classification, and policy evaluation all happen **on the endpoint**, against a
locally cached policy bundle. The control plane distributes policy and receives event
metadata — it is never in the path of an allow/block decision. That gives us offline
enforcement, low latency, and a story for customers who will not let file contents leave
their network. The same engine (`internal/detection`, `internal/policy`) is compiled into
the agent, the server-side discovery scanner, and the policy-testing tooling, so a rule
behaves identically wherever it runs.

## Observability

```bash
dssone-server -metrics-addr 127.0.0.1:9100    # then scrape http://127.0.0.1:9100/metrics
```

Prometheus text format, hand-rolled — `internal/server/metrics`. Off unless you pass the
flag, and **on its own listener**: the console port is reachable by anyone who can reach
the product and the agent port by the whole fleet, while `/metrics` has no authentication
of its own. Bind it where the scraper is.

What it exports:

| Metric | Answers |
| --- | --- |
| `dssone_http_requests_total{listener,method,route,status}` | Is it serving, and is it erroring |
| `dssone_http_request_duration_seconds{listener,route}` | How slow, as a histogram |
| `dssone_events_total{outcome}` | Is the fleet still reporting — accepted, duplicate or rejected |
| `dssone_events_rejected_total{reason}` | What the control plane is throwing away, and why |
| `dssone_endpoint_events_dropped_total` | What the *endpoints* have already thrown away — data that is gone |
| `dssone_endpoint_spool_events`, `_max` | What they are still holding — the warning that comes before the line above, summed and worst-single |
| `dssone_fleet_devices` | Endpoints the control plane is in contact with — the denominator for the two above |
| `dssone_siem_backlog_seconds`, `dssone_siem_destinations` | Is forwarding keeping up, and is anything configured to forward at all |
| `dssone_enrollments_total{outcome}` | Are devices getting in — enrolled, rejected, or failing on our side |
| `dssone_worker_runs_total`, `_errors_total`, `dssone_worker_last_run_timestamp_seconds{worker}` | Are the background jobs still running |
| `dssone_db_pool_connections{state}`, `dssone_db_pool_acquire_waits_total` | Pool exhaustion, before it becomes "everything is slow" |
| `dssone_kms_requests_total{operation,outcome}`, `dssone_kms_request_duration_seconds` | Is the customer's key manager answering, and how fast |
| `dssone_content_pack_version` | Which detection content this deployment distributes |
| `dssone_license_seats_used`, `_seats_max`, `_expiry_timestamp_seconds`, `_valid` | Is the fleet about to hit its cap, or the term its end |
| `dssone_build_info{version,commit}` | Which build is actually running |

**No tenant appears in any label, ever.** The registry refuses a label named `tenant`,
`device_id`, `email` and their relatives, and refuses any value shaped like a UUID — and it
panics rather than returning an error, because an error from an instrumentation call is one
nobody checks. Two reasons, and cardinality is the smaller one: a scrape is an
infrastructure surface, and `requests_total{tenant="..."}` hands the customer list to
whoever reads it. Per-tenant numbers live in the product, behind authentication.

For the same reason the `route` label is the ServeMux *pattern* — `/api/v1/devices/{id}`,
never the path. One series, not one per device.

The worker heartbeat is the metric worth alerting on. This codebase has already shipped two
background jobs that never ran at all and were noticed by nothing:

```
time() - dssone_worker_last_run_timestamp_seconds > 86400
```

The fleet counters exist for the same reason and were themselves an instance of it:
`dssone_events_total` and `dssone_enrollments_total` were declared when this package was written
and incremented by nothing, so the only evidence that a bank's endpoints were still
reporting was the HTTP request count — which stays healthy while every event in every batch
is being discarded. An absent series and a series sitting at zero look identical to a human
skimming `/metrics`. There is now a test that fails if a metric name is declared here and
emitted by nothing.

```
rate(dssone_events_total{outcome="accepted"}[15m]) == 0      # the fleet has gone quiet
rate(dssone_events_rejected_total[15m]) > 0                  # the control plane is refusing events
rate(dssone_endpoint_events_dropped_total[15m]) > 0          # the endpoints are discarding them
```

The last two are both data loss and they fail in opposite directions, which is why they are
separate series. A *rejection* is the control plane refusing something an endpoint managed
to deliver — usually a protocol disagreement, and the agent is told to drop it. A *drop*
happens on the endpoint, because its spool filled while it could not reach us; the control
plane learns of it only afterwards, from a counter the agent carries in its heartbeat.
Critical verdicts are never dropped, so what goes missing is telemetry rather than the
record of what was blocked — but the "who copied what" history still has a hole in it, and
the console's device list names which machines.

The second one deserves an alert rather than a dashboard: a rejected event is a
*permanently* lost event. The acknowledgement tells the agent to drop it from its spool and
nothing ever sends it again, so a fleet and a control plane that stop agreeing about the
protocol destroy data quietly and continuously.

The `reason` label is a closed set of codes (`internal/server/ingest.Reasons`), never the
rejection message. Two of those messages quote what the agent sent, and `/metrics` has no
authentication: a label built from one would let a single misbehaving endpoint mint a time
series per event. The registry's own guard does not catch that — it refuses tenant-ish label
names and id-shaped values, which is a disclosure defence, not a cardinality one.

Dropped events are a loss; queued events are a loss about to happen, and they are the ones
worth paging on, because they are the only ones you can still do something about:

```
dssone_endpoint_spool_events_max > 5000                     # one endpoint is backing up badly
dssone_siem_backlog_seconds > 900                           # a feed is falling behind the events
dssone_siem_destinations == 0                               # nothing is being forwarded anywhere
```

The third is not a redundant check. A deployment with no destinations configured and a
deployment whose feeds are all current both report a backlog of zero seconds, and the
difference between them is whether anyone's SOC is receiving anything. `dssone_fleet_devices`
does the same job for the spool gauges: zero queued events across zero endpoints and zero
queued across a healthy fleet are the same reading without it.

The thresholds above are examples, not defaults. What the control plane publishes is the
measurement; where the line sits depends on the fleet, and hard-coding one here would be a
statement about how much of a bank's record it is acceptable to lose.

These are refreshed by a background sweep once a minute, so they carry
`dssone_worker_runs_total{worker="fleet_spool"}` and `{worker="fleet_siem"}` like any other
job. When the query behind them fails **no gauge is written** — not a zero. Publishing zero
because the database did not answer would report an idle, healthy fleet at the moment the
control plane stopped being able to see one, and a monitoring system that says "fine" when
it is broken is worse than none. The failure shows up on `dssone_worker_errors_total` instead,
which is the series to alert on for it.

## Licensing

Only the private edition — the customer-hosted install — is licensed. In the multi-tenant
service we are the operator and entitlement is the billing system's problem, so
`-tenancy multi` (the default) ignores licences entirely and every development build runs
unlicensed. `-tenancy single` **requires** `-license`.

The deployments that need a licence are frequently the ones with no route to the internet
at all, so there is no licence server: the vendor signs a file, the customer copies it in,
and the binary verifies it against an Ed25519 public key stamped in at link time.

```bash
dssonectl license keygen -out vendor.key             # vendor, once
dssonectl license issue -key vendor.key \
  -customer "Alpha Bank Ltd" -devices 500 -days 365 \
  -deployment <id> -out alpha.lic                    # vendor, per agreement
dssonectl license show alpha.lic                     # either side
```

The `-deployment` id is printed by the server on every start (`"msg":"deployment"`) and
binds the licence to one installation. Omit it for a trial or a customer running several
environments; a bound licence is the only thing stopping one agreement covering two
production deployments, and it costs a re-issue if they rebuild from scratch.

### What a licence problem does, and does not, do

**It never stops the product protecting data.** Ingest, policy evaluation, the agents in
the field and the console all carry on regardless. What a lapsed or exhausted licence
refuses is *growth* — enrolling a machine that is not already a device here:

| Situation | Effect |
| --- | --- |
| Inside the term, seats free | Everything works |
| Expired, within 30 days | Everything works; console and logs say when enrollment stops |
| Expired, past 30 days | New machines cannot enrol. Nothing else changes |
| More devices than seats | New machines cannot enrol. Nothing else changes |
| Any of the above, machine **already enrolled** | Enrols. A rebuilt laptop is not a new seat |
| Any of the above, **certificate renewal** | Always allowed, never consulted |

Retiring a device frees its seat immediately. Seats are counted across every tenant in the
installation, because the installation is what was sold.

An expired licence is never fatal at startup. A licence that is *present and unreadable*
always is — in either tenancy mode — because "looks like a configuration problem, carry on"
is how an installation runs unlicensed for a year.

### The clock

An offline licence expires against the local clock and nothing else, and on an air-gapped
machine that clock is whatever somebody set. The highest time the deployment has ever seen
is recorded and only ever ratchets forward; expiry is judged against the later of it and
now, so winding the clock back stops time rather than reviving a licence. A day of slack
absorbs NTP corrections, and anything beyond that raises a banner rather than blocking —
it is at least as likely to be a misconfigured host as anybody being clever.

It cannot survive a database restored from before the rollback, or the superuser who
already owns the machine. Which is the honest limit of enforcing anything locally:

> **This is a commercial control, not a security boundary.** The customer holds the binary
> and can replace the public key and rebuild. Nothing here resists that and nothing here
> tries to — obfuscated code in the control plane of a data-protection product is a worse
> trade than the revenue it protects. What it does is make the entitlement unambiguous and
> accidental overuse visible. Deliberate circumvention is a contract problem.

There are deliberately **no feature tiers**: a `features` field in every licence that gated
nothing would be decoration. The token format is versioned by its prefix (`dslic1`) so that
when restrictions do arrive, a binary too old to enforce one refuses the licence outright
instead of ignoring it.

`GET /api/v1/license` reports the state to any authenticated role, auditors included, and
`dssone_license_seats_used` / `_seats_max` / `_expiry_timestamp_seconds` / `_valid` are on the
metrics listener. Alert on seats before the rollout that runs into the cap:

```
dssone_license_seats_used / dssone_license_seats_max > 0.9
```

## Detector content updates

Detection runs on the endpoint, and the endpoint's detector set is whatever was in the
binary when it was installed. In a bank that keeps a version for a year, the data behind
detection moves anyway — a new payments provider, a new term on a remittance advice, a new
token format. A **content pack** delivers those as a signed file rather than a release.

```bash
dssonectl content sign -key vendor.key -in pack.json -out pack.dscon   # vendor
dssonectl content show pack.dscon                                      # what it changes
dssonectl accuracy -content pack.dscon                                 # what it costs
dssone-server -content pack.dscon                                      # customer
```

A pack is JSON: `tables` (lookup entries such as UPI handles), `terms` (context terms added
to an existing detector), and `patterns` (new structural detectors). It rides to endpoints
inside the signed policy bundle, so a fleet picks it up on the next bundle rather than the
next upgrade.

### What a pack may and may not contain

| May | May not |
| --- | --- |
| Context terms for an existing detector | A new validator or checksum |
| Entries in a named lookup table | Redefining a built-in detector |
| New **structural** detectors (regex + terms) | Checksum-grade confidence without a validator |
| Confidence, evidence and cluster tuning | Omitting a redaction strategy |

The line is not convenience. Verhoeff, Luhn and the GSTIN check digit are algorithms, and
shipping an algorithm as data is a plugin system — a much bigger decision than this one. A
detector needing a new checksum still needs a release.

A data-defined regex is safe here specifically because **Go's regexp is RE2**: no
backtracking, linear in the input. The usual objection — that a pattern like `(a+)+$` turns
one document into a hung endpoint — does not apply, and there is a test recording that this
is the reason. On a PCRE-style engine this would need a complexity budget, not a length cap.

### Trust, and what happens when it fails

The pack is signed by the vendor and verified three times: by the control plane when it
loads it, by the bundle signature the agent pinned at enrollment, and **by the agent itself
against a key compiled into the agent binary**. The third is the one that matters. A content
pack is an instruction about what to look for, so a forged one is an instruction to stop
looking — and unlike a permissive policy, which is visible in the console, a missing
detector is not. A control plane that has been taken over can withhold a content update but
cannot forge one.

A pack that does not verify, is corrupt, or needs a newer engine leaves the endpoint on its
built-in detectors and logs loudly. The built-in set is complete on its own; packs add to
it. On the *server*, by contrast, a pack that is present and unreadable is fatal at startup:
an operator who has just copied a file in should find out immediately, not from a detection
rate that quietly never improved.

**Measure before shipping.** `dssonectl accuracy -content` scores the pack against the labelled
corpus. A pack that gains recall on one identifier and costs precision on another is
invisible otherwise, and is a hundred false positives a day in somebody's SOC.

### What the fleet is actually running

Shipping a pack and running it are different facts. Each agent reports the pack it applied in
its heartbeat, so `GET /api/v1/content` answers both halves, and the Devices page has a
**Detection** column:

```json
{ "reporting": 412, "on_version": 408, "behind": 4, "rejected": 0 }
```

`behind` is ordinary operations — a laptop shut in a drawer. **`rejected` is not.** A device
that refused a pack was handed detection content and would not verify it. On one machine
that is a badly copied file; across several with nothing else in common it is a distribution
path somebody has interfered with. The console says exactly that and names the hosts, and
the compliance probe `detection_content_current` ranks it above a fleet that is merely
lagging.

The agent resolves its content when it heartbeats rather than when it first inspects a file:
a quiet laptop that had received a pack and touched nothing used to report the built-in set,
which is a lie the console would have acted on.
