# Stage 3 report: log, event and evidence storage, log-lake tier

**Status: UNVERIFIED. Nothing was compiled, vetted, tested or run.** This host has no Go toolchain, make or Docker, and the shell is unstable. Every file and SQL statement was checked by reading only. Do not treat any item below as passing until the CI commands at the end have been run.

Branch: `phase1-rename-unify` (no new branch or worktree, nothing pushed).

## What was built, per FEAT

- **FEAT-001, object-store abstraction.** New `internal/objstore` package: a `Store` interface (Put/Get/Head/Delete/List/Presign), a local-filesystem backend (default), an S3-compatible backend (MinIO/SaaS) using stdlib `net/http` with hand-written SigV4 (no new dependency, `go.mod`/`go.sum` untouched), a `TenantStore` wrapper that confines keys to `tenants/<uuid>/`, and `Config`/`Open`. Server flags and env `DLP_OBJECTSTORE_*`. S3 credentials only through `secretFrom` (`_FILE` variants). With nothing configured the store is not opened.
- **FEAT-002, events partitioning.** Migration 0076 turns `events` into a monthly range-partitioned table on `occurred_at`. It is zero-copy: the old table becomes `events_legacy` and is attached as the oldest partition. FORCE RLS and a `tenant_isolation` policy sit on the parent and every partition. Two SECURITY DEFINER functions (`events_ensure_partitions`, `events_drop_partition`) are executable only by `dlp_system`. `store/event_partitions.go` adds the Go API, and `maintenance.RunEventPartitionMaintenance` runs hourly on every role under an advisory lock, with one synchronous ensure at startup that only warns on failure.
- **FEAT-003, partition-aware retention.** `Sweeper.partitionPass` runs before the per-tenant row-wise loop. It drops a partition only when no row is inside its own tenant's plan-capped window. An unknown tenant counts as keep, and soft-deleted tenants are included. The current and future months are never dropped. Each drop writes one `retention.partition_dropped` audit entry per affected tenant. New metric `dlp_retention_partitions_dropped_total`.
- **FEAT-004, log-lake tier (off by default).** Migration 0077 adds `retention_settings.lake_days` (default 365, check 30..3650, plan-capped). New package `internal/server/lake`: gzip NDJSON records under `lake/v1/tenant=<uuid>/dt=YYYY-MM-DD/hh=HH/`, a batching `Sink` (size/age flush, group commit, backpressure), an `ObjectScanner` reader behind the `lake.Source` seam, and a day-granular retention sweeper audited as `retention.lake_swept`. Ingest gets `SetLake` with mirror mode (best effort, Postgres unchanged) and tiered mode (non-incident-worthy events skip Postgres and the batch is not acked if the lake write fails). New API `GET /api/v1/lake/events` and `GET /api/v1/lake/export` (owner/admin/auditor, tenant from the Principal only, exports audited `lake.exported`, 404 when disabled). Flags `-lake-enabled`, `-lake-mode`, `-lake-node-id` (`DLP_LAKE_*`).
- **FEAT-005, Stage 2 carry-overs.** (a) Ingest ports in the compose files are now ranges, so `--scale ingest=N` works, with a `deploy_test` guard for the air-gap file. (b) Migration 0078 adds `policy_rollouts.updated_at` with a touch trigger, and the bundle poller calls `RolloutChangesSince` and wakes the tenant, so a ring promotion on one replica reaches ingest replicas. Both polls use a 5s overlap. (c) The agent now honours `Retry-After`: a 429 gives `RateLimitedError`, a 200 with `Retry-After` paces the next batch, and nothing is dropped from the spool.
- **FEAT-006, deploy and docs.** `DLP_OBJECTSTORE_DIR` and an `objects` volume in the air-gap and production compose files, with commented S3/lake examples. New opt-in `deploy/examples/compose.minio.yml` (profile `objectstore`). `deploy_test.go` removes `minio` from the forbidden list on purpose and adds `TestMinioIsNeverInADefaultManifest`. New ADR-0014, a superseding note on ADR-0007, and updates to ARCHITECTURE.md, ENTERPRISE_SAAS_PLAN.md, INSTALL.md, README.md and DATA_MODEL.md.

## Files touched (by area)

- `internal/objstore/*` (interface, fs, s3, sigv4, tenant, config, tests)
- `internal/server/store/migrations/0076_events_partitioning.sql`, `0077_retention_lake_days.sql`, `0078_rollout_updated_at.sql`
- `internal/server/store/`: `event_partitions.go`, `events.go`, `retention.go`, `rollout.go`, and tests (`event_partitions_test.go`, `rollout_changes_test.go`, `isolation_test.go`, `events_index_test.go`)
- `internal/server/maintenance/partitions.go`
- `internal/server/retention/` (sweeper, `partition_sweep_test.go`, lake hook)
- `internal/server/lake/*`
- `internal/server/ingest/` (lake hook and tests)
- `internal/server/api/lake.go`, `server.go`
- `internal/server/bundle/notifier.go`
- `internal/server/metrics/http.go`
- `cmd/dssone-server/main.go`, `objstore.go`, `lake.go`
- `internal/protocol/event.go`, `internal/agent/agent.go`, `internal/agent/client/client.go` and tests
- `deploy/airgap/compose.yml`, `deploy/production/docker-compose.yml`, `deploy/examples/compose.minio.yml`, `deploy/deploy_test.go`, `deploy/airgap/INSTALL.md`
- `web/console/src/lib/api.ts` (types only)
- `docs/adr/0014-storage-tiering-and-log-lake.md`, `docs/adr/0007-*.md`, `docs/ARCHITECTURE.md`, `docs/ENTERPRISE_SAAS_PLAN.md`, `docs/DATA_MODEL.md`, `README.md`
- `.agents/tasks/stage3-storage/*`

## Design decisions and deviations

- 0076 drops the legacy `events_pkey` and `(tenant_id, event_id)` unique instead of renaming them, because a renamed single-column unique would stay on `events_legacy` only and reject an event_id the other partitions accept. There is no temporary CHECK before attach, since validating it is itself a full scan.
- `events_ensure_partitions` starts from the highest existing upper bound, so a stalled worker fills the gap. The current month's rows stay in `events_legacy` until retention can drop it, so `events_legacy` is never droppable during the migration month.
- `DropEventPartition` takes the advisory lock and returns `ErrPartitionMaintenanceBusy` when busy. It is idempotent in Go (missing partition = success), not by editing 0076.
- Retention writes one audit entry per tenant, because audit chains are per tenant. There is no `PassReport` field, only a log line and a metric.
- Lake keys go to the raw store under `lake/v1/tenant=<uuid>/...`, not through `TenantStore` (it would prefix `tenants/<uuid>/`). Isolation is the key layout, prefix-only listing, a cursor prefix check and a per-record `tenant_id` drop. Recorded in ADR-0014.
- Lake routes allow owner, admin and auditor (not only admin/auditor), because `IsAdmin()` means owner or admin.
- `Source.Query` returns `(next string, err error)` so the cursor has somewhere to go.
- The mirror-mode lake append happens after `db.IngestEvent` and skips duplicates, so retries do not double-write.
- On a 429 the agent uses `max(jitter(d), d)`, so jitter only adds delay and the pause is never shorter than `Retry-After`.
- `RolloutChangesSince` returns `[]uuid.UUID` (no `RolloutChange` struct).
- S3 flag is `-objectstore-s3-path-style`. With an endpoint set, S3 is always path-style. `TenantStore` methods take tenant-relative keys.
- The `manifests` entry `docker-compose.yml` in `deploy_test` is `deploy/docker-compose.yml` (a Postgres-only dev file), not the production file.
- Review issues (all non-blocking): inline S3 credentials are still accepted next to `_FILE`; the fs backend leaves empty `dt=`/`hh=` directories after lake sweeps; a forged cursor containing `..` returns 500 instead of 400; a non-root user on a fresh root-owned `objects` volume could fail at first write rather than at startup; retention check and drop are separate transactions (theoretical race, covered by the ingest-window guard).

## Open items

- **Production compose is not covered by `deploy_test`.** `deploy/production/docker-compose.yml` was edited but is not in `manifests`. It is only read directly by the MinIO guard. This is a Stage 2 gap that remains.
- **Evidence and quarantine upload endpoints are not built.** The object store has key classes for them, but there are no upload endpoints (still deferred per ADR-0004).
- **Search engine is only a seam.** `lake.Source` is documented, and no OpenSearch or ClickHouse code or image exists.
- **Tiered-mode caveat.** Tiered mode keeps allow/log events out of Postgres, so console counts, risk scoring and correlation skip them. It is at-least-once (a retry can store a record twice, so readers key on `event_id`). It is opt-in.
- **Dedupe key now includes `occurred_at`.** It is `(tenant_id, event_id, occurred_at)`, with primary key `(id, occurred_at)`. This is safe only because agents resend the spooled event unchanged.
- The console retention form was not changed (types only). The retention response needs a `lake_enabled` flag first.
- The lake sweep deletes by UTC day, so records live between `lake_days` and `lake_days + 1` days.
- Hand-written SigV4 test vectors (`get-vanilla` and AWS-docs presign) were written from memory. If only those two assertions fail, recheck the constants before suspecting the signer.
- Likely CI fix spots: struct fields named `lake` shadowing the package name (vet), test references to `store.Event.EventID` and `f.env.AdminConn`, the gzip truncation test, the planner assertions in `events_index_test.go`, and the 0076 statements (LIKE with PARTITION BY, FK matching on attach, `attach ... from (minvalue)`, `regexp_replace` of `pg_get_indexdef`).
- MinIO and `mc` image tags in the example, `mc ready local`, and the compose override merge are unconfirmed.

## Stage 2 carry-over outcomes

- Scalable ingest ports: done in both compose files (air-gap guarded by `TestTheIngestServiceHasNoFixedHostPorts`). Whether Docker accepts the host port range with `--scale` is unverified.
- DB-visible rollout wake: done (0078, trigger, poller, 5s overlap). Covered only by a store test. `Service.Run` polling has no direct test.
- Agent `Retry-After` handling: done and unit-tested on paper (`parseRetryAfter`, `uploadPause`). Not run.
- Production compose coverage in `deploy_test`: not done, still open.

## Migrations added

- `0076_events_partitioning.sql`: partitions `events`, attaches the old table as `events_legacy`, RLS, grants, the two SECURITY DEFINER functions. It takes one scan and a brief ACCESS EXCLUSIVE lock at attach.
- `0077_retention_lake_days.sql`: `lake_days` column, default 365, check 30..3650.
- `0078_rollout_updated_at.sql`: `policy_rollouts.updated_at`, touch trigger, index.

## CI commands to run (none has been run)

```
go mod tidy                      # expect no diff
go build ./...
go vet ./...
GOOS=windows go vet ./...
make test
go test ./deploy/...
go test ./internal/server/store/...     # needs Postgres 16 via Docker
go test ./internal/objstore/... ./internal/server/lake/... ./internal/server/retention/... ./internal/server/ingest/... ./internal/server/bundle/... ./internal/agent/...
docker compose -f deploy/airgap/compose.yml config --quiet
cd web/console && npm ci && npm test && npm run build
```

**To be explicit: no build, vet, test, migration, compose render or npm command was executed for Stage 3.**
