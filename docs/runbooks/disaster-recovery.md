# Disaster recovery

What to do when the control plane, or the database under it, stops working. Written
against what is actually shipped today, not the target architecture — see "What this is
not" below for where the two diverge and why that matters.

## The topology this covers

`docs/ARCHITECTURE.md` describes two independently scaled deployments, API and ingest.
`cmd/dssone-server -role` now accepts `api | ingest | combined`: `combined` (the default) is
everything in one process, `api` serves the console only, and `ingest` runs the agent mTLS
listener and the event pipeline on their own. A `worker` role is still not implemented. The
default deployment — including the air-gap reference bundle (`deploy/airgap/compose.yml`) —
is a single `-role=combined` process that serves the console API, the agent mTLS listener,
event ingestion, and every background worker (escalation, retention, quarantine, fleet
gauges) together. The manifests also ship an optional `ingest` service that is off by default
(profiles-gated); an operator turns it on to scale intake separately.

This runbook is written for the single combined process, which is what most deployments run.
A separately deployed `ingest` tier is now a real thing that can fail over: the failure modes
below (state lives in Postgres, the process itself holds none) apply to it unchanged, and an
ingest replica that dies is replaced the same way — start a fresh one against the same
`DLP_DATABASE_URL` / `DLP_SYSTEM_DATABASE_URL`, with no state to recover. The console keeps
serving while the ingest tier is down, which is the whole point of the split.

## What is, and is not, at risk

**The process itself holds no durable state.** Every fact this control plane knows —
tenants, devices, events, incidents, policy, audit log — lives in PostgreSQL. A crashed or
killed `dssone-server` process is not a data-loss event: start a fresh one pointed at the same
`DLP_DATABASE_URL` / `DLP_SYSTEM_DATABASE_URL`, or restart the existing one, and it picks up
exactly where the database is. Nothing needs to be recovered on the process side.

**Agents do not lose events during a control-plane outage.** An event an agent cannot
deliver goes into an encrypted, disk-backed spool that survives up to seven days offline
(`docs/AGENT_PROTOCOL.md`), and is delivered once the control plane is reachable again,
deduped on `(tenant_id, event_id)` so a retry cannot double-count. An outage shorter than
that window loses nothing. A console user simply cannot reach the console until the process
is back — no different from any other web application being down.

**The database is the one thing that is not trivially replaceable.** Everything above
assumes Postgres itself is intact. If it is not — the disk is gone, the primary is
unrecoverable, a bad migration corrupted data — recovery means restoring from backup, and
that is where the one real, already-shipped disaster-recovery primitive in this codebase
applies: see "Restoring from backup" below.

## Detecting a problem

Two endpoints, deliberately different questions (`internal/server/api/handlers.go`):

- **`GET /healthz`** — the process is alive and answering HTTP. Always `200` if the process
  is up at all; it does not touch the database.
- **`GET /readyz`** — the process can reach Postgres right now (`db.AppPool().Ping`). `503`
  on a database blip. This is the one a load balancer or an orchestrator's restart policy
  should watch: a process that is alive but cannot serve should be drained or restarted, not
  left in rotation, but a *live* process failing this check does not mean the process itself
  is broken — check Postgres first.

Background workers publish their own health independent of request traffic:
`dssone_worker_runs_total` and `dssone_worker_errors_total`, both labelled `worker=...`
(`escalation`, `retention`, `quarantine`, `fleet_spool`, `fleet_siem` —
`internal/server/metrics/http.go`'s `WorkerPass`), and
`dssone_worker_last_run_timestamp_seconds` per worker. A worker that has stopped running
entirely — not erroring, simply silent — shows up as that timestamp aging past its own
interval, the same alert shape `docs/ROADMAP.md` already specifies for the fleet-gauge
worker.

## Recovery steps

### The process crashed, hangs, or fails `/readyz`

1. Check `/readyz` and the process logs first: is this the process, or is it Postgres?
   `/readyz` returning `503` with everything else healthy almost always means the database,
   not the server, needs attention — go to the next section.
2. If it is the process itself (a panic, an unresponsive process that still holds its
   listening socket, a bad deploy), restart it. There is no state to migrate or drain: the
   next instance connects to the same database and is immediately consistent with the last
   one. In the air-gap reference deployment this is `docker compose restart server`; under
   any other supervisor, whatever that supervisor's own restart command is.
3. Confirm recovery with `/readyz`, then confirm the workers resumed:
   `dssone_worker_last_run_timestamp_seconds` should advance within each worker's own interval
   (`EscalationSweepInterval` and the equivalent constants for the others).

### Restoring from backup

This is the scenario `internal/server/preflight` exists for, and it is real, tested
infrastructure, not aspirational:

1. Restore the Postgres dump onto the target host with ordinary `pg_restore` /
   your Postgres provider's own restore path. This document does not prescribe a backup
   *mechanism* — that is infrastructure the operator already owns — only what to do once a
   restore has happened.
2. Set `DLP_CA_KEK` (or `DLP_CA_KEK_FILE`) to the key encryption key that sealed the
   database being restored. Every tenant CA key, signing key, EDM salt, and outbound secret
   in this database is sealed under it; the wrong key does not fail loudly — see
   `internal/server/deploykey`'s own header for exactly why a quiet failure here is worse
   than a loud one.
3. Run `dssone-server -verify` before pointing any traffic, agent or console, at the restored
   database. This is the answer to "did the restore actually work" that generic Postgres
   tooling cannot give: it does not just confirm the rows are present, it confirms they are
   *openable* — schema version, the KEK, and every sealed value, the object store and patch
   repository when configured, the patch signing key, plus the audit log's own
   hash chain. The step-by-step version, with expected output, is
   [restore-drill.md](restore-drill.md) (`internal/server/preflight/preflight.go`'s own header spells out exactly what
   each check covers and what it deliberately does not).
4. Only after `-verify` reports clean, start the process for real and let the fleet
   reconnect. Agents that spooled during the outage deliver on their own next successful
   contact — nothing needs to be replayed manually.

If `-verify` reports the KEK does not match, `-accept-kek-change` exists for the case where
the old key is genuinely and permanently lost — read its own flag description in
`cmd/dssone-server/main.go` before using it: everything sealed under the old key stays
unreadable forever, which is a deliberate, irreversible trade-off, not a routine step.

### Restoring to a point in time (PITR)

Use this when the database is running but wrong: a bad migration, a mistaken bulk delete.
A dump gives you last night; PITR gives you the minute before the mistake, if WAL archiving
was on. The settings (`archive_mode`, `archive_command` via pgBackRest or WAL-G,
`restore_command`, `recovery_target_time`, `recovery_target_action = 'promote'`) are in
[deploy/production/POSTGRES_HA.md](../../deploy/production/POSTGRES_HA.md). Then follow
"Restoring from backup" from step 2: the matching `DLP_CA_KEK` and `-verify` still apply. A
PITR database without the key that sealed it is not usable, so the key must be restorable
separately from the database backups. Events still held in agent spools redeliver after the
restore; console-side changes made after the target time are lost.

### The database primary failed over

With a synchronous standby (managed Multi-AZ, or Patroni), the database promotes itself and
the process needs no action. Connections drop for the failover (budget for a minute or two;
unmeasured), `/readyz` returns 503 meanwhile so the load balancer drains the replica, and the
pool reconnects. If it does not, restart the process. Afterwards run `-verify` once. If the
standby was asynchronous, the last moments of acknowledged writes may be missing, which is the
documented trade-off in POSTGRES_HA.md. The audit chain check in `-verify` will tell you if
the cut left a chain inconsistent.

### The object store was lost or restored separately

`-verify` also checks the object store and patch repository when they are configured: a
sealed canary is written, read back, opened and deleted, so a wrong bucket, wrong credentials
or an unwritable directory shows up as a FAILED line before the fleet reconnects. It does not
prove old objects are intact. Restore the store from its own versioning, replication or
snapshots (POSTGRES_HA.md, "Object store durability").

## A drill has actually been run

The four steps above were exercised for real, once, against a live `dssone-server` and a real
Postgres 16 instance — not read through and assumed correct. What was done: a tenant, three
devices, fifteen events, and a bundle signing key and tenant CA sealed under a real
`DLP_CA_KEK` were created through the real enrollment service and console API; `pg_dump -Fc`
took a real backup; the database was dropped outright (`DROP DATABASE`, the actual "the disk
is gone" scenario, not a simulation of one); `pg_restore` rebuilt it; `dssone-server -verify`
reported all four checks clean (schema, deployment key, both sealed values, the audit
chain); and the process then started for real and served the restored tenant's events back
over the real console API. Run twice more with a deliberately wrong `DLP_CA_KEK`: `-verify`
failed both sealed-value checks and exited non-zero with the exact message quoted above,
confirming the "does not fail loudly" risk step 2 warns about is actually caught, not just
asserted.

What this closes: confidence that the documented procedure is *complete and correct* — no
missing step, no stale flag name, no wrong environment variable — because a real run through
it, on a real failure it did not already know the shape of, is what would have caught any of
those. What this does not close, and is not being claimed to: an RTO or RPO. The drill ran
against a toy database — a handful of rows, a 146 KB dump — on this sandbox's shared
hardware, and `CREATE DATABASE` + `pg_restore` + `-verify` together completed in well under
a second. That number is not reported here because it would be actively misleading: restore
time is dominated by the size of the dump and the I/O of the target host, neither of which
this drill exercised at anything resembling a real tenant's data volume or a production
disk. It proves the mechanism works end to end; it says nothing about how long it takes at
scale. **The next real step is the same drill against a production-representative data
volume and hardware, and that number — not this one — is what belongs in "What this is
not" below.**

## What this is not

**No measured RTO or RPO.** This document describes the mechanics of recovery — what state
exists where, what to check, in what order — not a time commitment. The *design targets*
in [deploy/production/POSTGRES_HA.md](../../deploy/production/POSTGRES_HA.md) (synchronous
standby, WAL archiving) are explicitly labelled "targets to design for, NOT measured", and
stay that way until someone has run the [restore drill](restore-drill.md) at production
volume and recorded the times. An RTO or RPO is a
promise backed by having actually run the recovery under timed, *realistic* conditions —
representative data volume, representative hardware — at least once. "A real drill has
actually been run" above describes a real drill, but at toy scale on shared sandbox
hardware, which is deliberately not that. Writing a number here from it would be exactly the
kind of claim this project's own compliance philosophy
([docs/features/09-compliance-governance.md](../features/09-compliance-governance.md))
holds itself to never make: a control asserted as satisfied by more than what has actually
been verified. When the production-scale drill happens, its real, measured numbers belong
here.

**No orchestration.** Nothing here starts a replacement process automatically. That is
infrastructure the operator's own supervisor, container orchestrator, or process manager
provides — a restart policy, a health-check-driven replacement, an alert that pages someone
— the same boundary `docs/ARCHITECTURE.md` already draws around what this codebase
provides versus what a deployment brings to it.

**No separate ingest-tier procedure**, for the reason stated at the top: there is no
separate ingest-tier deployment yet to have one.
