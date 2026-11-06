# ADR-0014: Storage tiering: partitioned Postgres, object storage, and an optional log lake

**Status:** accepted · **Date:** 2026-11-06

**UNVERIFIED:** everything described here was written and reviewed by reading only. No
Go toolchain, `make` or Docker was available when it was built, so none of it has been
compiled, tested or run against a real Postgres or S3 endpoint.

## Context

[ADR-0007](0007-events-in-postgres-for-now.md) put events in PostgreSQL and named three
triggers for revisiting that: sustained ingest above 500 events/second or a tenant past 10
million events, p99 event-query latency above 2 seconds, and a committed need for
full-text search. The Enterprise SaaS plan (decision D2) sized the target at roughly 100 GB
of events a day, which a single unpartitioned `events` table cannot retain for a year,
and which retention could only trim row by row.

Two other things had no storage home at all: evidence bundles, quarantined files and report
PDFs, and a cheap long-retention copy of the event stream for audit and export.

## Decision

Storage is tiered, and every tier above PostgreSQL is optional.

- **PostgreSQL is the hot tier.** Incidents, audit and the recent window of `events` stay
  there. `events` is partitioned by month on `occurred_at` (migration 0076). The existing
  table is attached as `events_legacy` without copying rows. Partitions are created three
  months ahead by an advisory-locked worker, so replicas do not race.
- **Object storage holds evidence, exports, reports and quarantine data**, and the lake.
  `internal/objstore` has two backends: a local directory (the default, on the `objects`
  volume) and an S3 client. The S3 client is hand-written on `net/http` with SigV4: there is
  no SDK in `go.mod`, and no new dependency could be added without a way to update `go.sum`.
  A tenant wrapper forces the `tenants/<uuid>/<class>/` prefix and rejects `..`, absolute
  paths, backslashes and NUL, because object storage has no row-level security.
- **The log lake is off by default.** With `DLP_LAKE_ENABLED=true` and an object store
  configured, events are also written as gzip NDJSON under
  `lake/v1/tenant=<uuid>/dt=YYYY-MM-DD/hh=HH/<node>-<uuid>.ndjson.gz`. There are two modes:
  - `mirror` (default when enabled): Postgres keeps every event exactly as before; the lake
    gets an asynchronous, best-effort copy.
  - `tiered`: events whose verdict is allow or log go to the lake only, and the batch is not
    acknowledged until the lake write is durable. A lake failure fails the batch so the agent
    retries. **Caveat:** those events are no longer in Postgres, so any console count or
    report derived from the `events` table omits them. Tiered mode is at-least-once: a retry
    can store a record twice, and readers key on `event_id`.
- **The dedupe key now includes `occurred_at`.** Postgres requires the partition key in every
  unique constraint, so `unique (tenant_id, event_id)` became
  `unique (tenant_id, event_id, occurred_at)` and the primary key `(id, occurred_at)`. This is
  safe because the agent resends the identical spooled event, so `occurred_at` is the same on
  retry. An event re-sent with the same `event_id` and a different `occurred_at` is now stored
  as a second row.
- **Format.** gzip NDJSON now. Each object carries a codec marker so zstd or Parquet can be
  added without rewriting old objects.
- **Retention.** Hot rows follow `event_days` as before. The lake follows a new per-tenant
  `retention_settings.lake_days` (default 365, range 30 to 3650, capped by plan like the other
  windows) and is swept by UTC day. A monthly partition is dropped only when no row in it is
  still inside its own tenant's window; rows belonging to tenants the pass does not know are
  kept. The current month is never dropped. Row-wise purge remains for partitions that cannot
  be dropped. Each drop is audited per tenant that had rows in it.
- **Query and export** go through a tenant-scoped API (`GET /api/v1/lake/events` and
  `/export`, owner, admin and auditor roles). The tenant comes from the authenticated
  principal, the reader lists only that tenant's prefix, and it discards any line whose
  `tenant_id` does not match.
- **Search seam.** The reader is behind a `lake.Source` interface whose only implementation
  scans objects. A search engine can be added behind it without touching the API or sink.

## Consequences

- A default install changes little: one local `objects` volume and `DLP_OBJECTSTORE_DIR`.
  No lake, no S3, no extra service.
- Retention at volume becomes a metadata operation (drop a partition) instead of a long
  delete plus vacuum.
- The first start after upgrade runs migration 0076: one scan to build the new parent indexes
  on `events_legacy` and a brief `ACCESS EXCLUSIVE` lock. `events_legacy` holds the current
  month's rows and cannot be dropped until its upper bound has passed and every tenant window
  has moved beyond it.
- The lake is a scan, not an index. Query latency grows with the time range and the volume
  scanned. This is acceptable for audit and export and is the reason the seam exists.
- Lake objects are written under `lake/v1/tenant=<uuid>/` on the raw store, not through the
  `tenants/<uuid>/` wrapper. Isolation there is the key layout plus the reader checks above.
  Folding the lake under the wrapper would change the key layout and needs a migration of
  existing objects.
- Not done: no endpoint upload path for quarantined files (deferred by
  [ADR-0004](0004-agent-safety.md)), so those classes have a key layout and the tenant
  wrapper but no producer yet. No patch distribution (Stage 4).

## When to wire a search engine (OpenSearch or ClickHouse)

OpenSearch remains deferred, now behind `lake.Source`. Revisit when any of these holds:

- Sustained lake query latency is too high for the interactive console on realistic ranges.
- A committed need for full-text search or aggregation over event fields.
- A typical query scans more than a few TB (the exact threshold is to be set from measured
  scan rates, not guessed here).

ADR-0007's 500 events/second and 10-million-event triggers now route to the lake first.

## Alternatives rejected

- **Bundle MinIO.** One more stateful service for a bank to patch and scan, for a store that
  is a directory by default. MinIO appears only in the opt-in, profile-gated
  `deploy/examples/compose.minio.yml`, outside the air-gap bundle.
- **A Kafka or NATS buffer in front of ingest.** Postgres plus group-commit to the lake gives
  the durability we need; a broker adds an operational component with no consumer.
- **An S3 SDK dependency.** Large, and `go.sum` could not be updated in the environment this
  was built in. The SigV4 subset needed is small and covered by tests.
