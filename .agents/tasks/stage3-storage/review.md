# Stage 3: partitioned events, object storage, optional log lake

Stage 3 moves `events` to monthly range partitions with a replica-safe, advisory-locked maintenance worker, adds an `objstore` abstraction (fs default, stdlib-SigV4 S3 backend, tenant-confining wrapper), and builds an off-by-default log lake (gzip NDJSON, tenant/day/hour keys, mirror and tiered modes, per-tenant plan-capped `lake_days`, a `lake.Source` seam for a future search engine). Retention now drops whole partitions only when no row is inside its own tenant's plan-capped window, and deletes row-wise otherwise. The Stage 2 carry-overs (scalable ingest ports, DB-visible rollout wake, agent Retry-After) ride along. Nothing was compiled or run (no Go toolchain). Every commit message and every FEAT `findings` field says UNVERIFIED, and I found no claim that a build or test passed.

Watch for: (1) tiered mode keeps allow/log events out of Postgres, so console counts, risk scoring and correlation skip them. It is opt-in and documented (confirmed). (2) The S3 credential reader still accepts inline env vars next to the `_FILE` form (confirmed, low). (3) Nothing here was compiled, so compile-level confidence rests on reading only.

**Verdict**: APPROVED

## High-level view

The partitioning migration is zero-copy. The old table is renamed `events_legacy` and attached as the oldest partition. The unique key becomes `(tenant_id, event_id, occurred_at)` and the primary key `(id, occurred_at)`. Both are documented, and `IngestEvent`'s `ON CONFLICT` and the incident-attach `UPDATE` were changed to match. The parent and every partition get FORCE RLS and a `tenant_isolation` policy. `events_ensure_partitions` creates the policy and FORCE on each new partition. `TestEveryTenantScopedTableForcesRLS` was extended to accept relkind `p` and to check partitions separately.

Partition DDL goes through two SECURITY DEFINER functions with `search_path = public, pg_temp`. Execute is revoked from PUBLIC and granted only to `dlp_system`. Drop accepts only names matching `events_(pNNNNNN|legacy)` that are actual children of `events`. Callers take a transaction-scoped advisory lock and map `lock_timeout` to "busy, retry next pass". The worker runs on every role.

Retention builds each tenant's cutoff the same way `Tenant()` does (stored or default settings, then plan cap, soft-deleted tenants included). A partition is droppable only if no row is at or after its tenant's cutoff, and a tenant missing from the snapshot counts as keep. The current and future months are never dropped. Neither is any month inside the 31-day ingest acceptance window, which stops a late event hitting a missing partition. Every drop writes one `retention.partition_dropped` audit entry per affected tenant, with the tenant list captured before the drop. If the settings read fails, the whole pass is skipped rather than falling back to defaults.

Lake isolation is two layers: the tenant-first key layout (`lake/v1/tenant=<uuid>/dt=/hh=/`) and a reader that drops any record whose `tenant_id` differs and rejects a cursor outside the caller's prefix. The tenant comes from the Principal only. There is no tenant query parameter. Roles are owner, admin and auditor, and exports are audited. Lake retention is day-granular, capped by plan, and idempotent across replicas.

## Issues (non-blocking observations, none require changes before merge)

1. **Inline S3 credentials accepted** (confirmed, low): `buildObjectStore` uses `secretFrom`, which allows inline `DLP_OBJECTSTORE_S3_*` as well as `_FILE`, and the `config.go` error text advertises the inline form. The shipped manifests use `_FILE` only. Consider dropping the inline form from the error text.
2. **Lake bypasses `TenantStore`** (confirmed, low): lake keys use the raw `Store` under `lake/v1/tenant=...`, not the `tenants/<uuid>/` wrapper. This is recorded in ADR-0014 and backed by the reader's record-level tenant check, but the `objstore` package doc says tenant data should only be handled through `TenantStore`.
3. **fs backend leaves empty directories after lake sweeps** (likely, low): `Delete` does not prune parents, so dt=/hh= directories accumulate.
4. **Cursor naming a `..` key returns 500** (possible, low): a forged cursor with a `..` segment passes the prefix check, then `ValidateKey` rejects it. It should be a 400, but there is no data exposure.
5. **Default compose now sets `DLP_OBJECTSTORE_DIR`** (likely, low): this opens an fs store on a new named volume in the default deploy. Nothing consumes it unless the lake is enabled. Postgres-only behaviour is unchanged and no minio, opensearch or nats is added. A non-root user on a fresh root-owned volume could fail at first write, not at startup.
6. **Retention check and drop are separate transactions** (possible, low): a tenant lengthening its window between the snapshot and the drop is a theoretical race. The ingest-window guard covers late writes.
7. **Compile and runtime unverified** (confirmed, informational): this is honestly disclosed everywhere. CI must run the commands listed in the FEAT files, in particular the 0076 migration on a populated database and the extended RLS test.

<details>
<summary>Details</summary>

### Retention cannot delete rows still inside a tenant's window

`EventPartitionHasLiveRows` left-joins events to the per-tenant cutoff arrays. A row is live if its tenant is absent from the arrays or `occurred_at >= cutoff`. This matches `PurgeEventsBefore`'s `< cutoff` delete predicate. An empty tenant list makes every row live. The partition bounds are passed in so the planner prunes to that partition. `events_legacy` has `To` at the month after the migration, so it cannot be dropped during the migration month. `planCap` errors return 0 (no cap), which lengthens a window, so the failure is safe.

### Partition migration (0076)

The `like ... including constraints` parent copies NOT NULLs and CHECKs. Every non-constraint index is re-created on the parent under its original name, and the legacy copy is renamed so attach matches by definition. The only non-constraint indexes on `events` (0005, 0012, 0015, 0031) are non-unique, so the partition-key rule on unique indexes does not bite. Legacy RLS is disabled only for the transaction's `max(occurred_at)` read, then re-enabled and forced. `dlp_system` is BYPASSRLS, so the system-side partition queries see all tenants. The FORCE RLS owner pitfall is handled for the migration role. The attach scan and the index builds cost one lock window, documented in the migration header.

### Lake sink

Mirror mode is best effort and never blocks ingest. Tiered mode acknowledges only after `AppendDurable` returns. It is at-least-once, because a context cancel cannot recall buffered records, and this is documented. `FromIncoming` has no evidence field, so evidence cannot reach the lake by construction. The S3 `Put` buffers in memory, which suits the scratch image and the 8 MiB flush size. It would not suit future large evidence objects.

### Carry-overs

The ingest ports are ranges, and `TestTheIngestServiceHasNoFixedHostPorts` guards them. `deploy_test.go` removes `minio` from the forbidden list on purpose, keeps opensearch, elasticsearch, nats, redis and kafka forbidden, and adds `TestMinioIsNeverInADefaultManifest`, which requires profile `objectstore` on the example. The 0078 trigger bumps `policy_rollouts.updated_at`, and the poller adds a 5s overlap, so a late commit is not a lost wake. In the agent, a 429 pause is never shorter than the server's hint, and a 200 with Retry-After paces the next batch. Nothing is dropped from the spool.

### Not tested or unverifiable here

Compile and vet, the migration on a populated database, the compose merge of the MinIO override, and the MinIO image tags. The production compose is still outside `manifests` (a pre-existing Stage 2 gap, restated honestly in FEAT-005). Nothing was pushed: `phase1-rename-unify` is the only branch containing HEAD. The "Stage 3:" capstone commit is expected from a later step.

</details>

<details>
<summary>File map</summary>

- `internal/objstore/*`: store interface, fs, S3 with SigV4, tenant wrapper, config and tests
- `internal/server/store/migrations/0076..0078`: partitioning, lake_days, rollout updated_at
- `internal/server/store/event_partitions.go`: list, ensure, drop (advisory-locked) and live-row check
- `internal/server/retention/*`: partition pass, audit, lake hook, plan cap of lake days
- `internal/server/lake/*`: format, sink, reader (the `Source` seam), retention
- `internal/server/api/lake.go`, `server.go`, `retention.go`: lake query and export, `lake_days`
- `internal/server/ingest/service.go`: mirror and tiered hooks
- `internal/server/maintenance/partitions.go`, `cmd/dssone-server/*`: worker and wiring
- `internal/agent/*`, `internal/server/bundle/notifier.go`: carry-overs (b) and (c)
- `deploy/*`, `docs/*`, `README.md`, ADR-0014: compose, guards, docs

Full diff: `git diff 4798bb5...HEAD`

</details>
