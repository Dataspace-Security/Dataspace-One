# Disaster recovery

What to do when the control plane, or the database under it, stops working. Written
against what is actually shipped today, not the target architecture — see "What this is
not" below for where the two diverge and why that matters.

## The topology this covers

`docs/ARCHITECTURE.md` describes a target state of two independently scaled deployments,
API and ingest. That is not what runs today. `cmd/dlp-server -role` accepts `api | ingest |
worker`, but only `api` is implemented — `ingest` and `worker` fail to start with "role
%q is not implemented yet" (`cmd/dlp-server/main.go`). Every deployment that exists today,
including the air-gap reference bundle (`deploy/airgap/compose.yml`), runs one process —
`-role=api` — that serves the console API, the agent mTLS listener, event ingestion, and
every background worker (escalation, retention, quarantine, fleet gauges) together.

So "a runbook for the ingest tier failing over," as originally framed in
[docs/features/11-platform-deployment.md](../features/11-platform-deployment.md), describes
a tier that is not yet a separate thing to fail over. This runbook is for the one process
that is real today. When `-role ingest` ships as its own deployment, this document needs a
second section, not a rewrite of this one — the failure modes below (state lives in
Postgres, the process itself holds none) apply to that deployment too.

## What is, and is not, at risk

**The process itself holds no durable state.** Every fact this control plane knows —
tenants, devices, events, incidents, policy, audit log — lives in PostgreSQL. A crashed or
killed `dlp-server` process is not a data-loss event: start a fresh one pointed at the same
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
`dlp_worker_runs_total` and `dlp_worker_errors_total`, both labelled `worker=...`
(`escalation`, `retention`, `quarantine`, `fleet_spool`, `fleet_siem` —
`internal/server/metrics/http.go`'s `WorkerPass`), and
`dlp_worker_last_run_timestamp_seconds` per worker. A worker that has stopped running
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
   `dlp_worker_last_run_timestamp_seconds` should advance within each worker's own interval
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
3. Run `dlp-server -verify` before pointing any traffic, agent or console, at the restored
   database. This is the answer to "did the restore actually work" that generic Postgres
   tooling cannot give: it does not just confirm the rows are present, it confirms they are
   *openable* — schema version, the KEK, and every sealed value, plus the audit log's own
   hash chain (`internal/server/preflight/preflight.go`'s own header spells out exactly what
   each check covers and what it deliberately does not).
4. Only after `-verify` reports clean, start the process for real and let the fleet
   reconnect. Agents that spooled during the outage deliver on their own next successful
   contact — nothing needs to be replayed manually.

If `-verify` reports the KEK does not match, `-accept-kek-change` exists for the case where
the old key is genuinely and permanently lost — read its own flag description in
`cmd/dlp-server/main.go` before using it: everything sealed under the old key stays
unreadable forever, which is a deliberate, irreversible trade-off, not a routine step.

## What this is not

**No stated RTO or RPO.** This document describes the mechanics of recovery — what state
exists where, what to check, in what order — not a time commitment. An RTO or RPO is a
promise backed by having actually run the recovery under timed, realistic conditions at
least once; that drill has not happened, and a number written here without one would be
exactly the kind of claim this project's own compliance philosophy
([docs/features/09-compliance-governance.md](../features/09-compliance-governance.md))
holds itself to never make: a control asserted as satisfied by more than what has actually
been verified. When that drill happens, its real, measured numbers belong here.

**No orchestration.** Nothing here starts a replacement process automatically. That is
infrastructure the operator's own supervisor, container orchestrator, or process manager
provides — a restart policy, a health-check-driven replacement, an alert that pages someone
— the same boundary `docs/ARCHITECTURE.md` already draws around what this codebase
provides versus what a deployment brings to it.

**No separate ingest-tier procedure**, for the reason stated at the top: there is no
separate ingest-tier deployment yet to have one.
