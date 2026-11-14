# ADR-0010: Patch domain on PostgreSQL + forced RLS, folded into dssone-server

**Status:** accepted · **Date:** 2026-10-31

## Context

The offline patcher that is being merged into Dataspace One kept its own state in a
separate server process with its own embedded store. That store had no tenant concept,
no row-level isolation, and its own backup, key and upgrade story. Running it beside the
DLP control plane would give a customer two servers, two databases to back up, and two
different answers to "can tenant A see tenant B's rows".

The DLP control plane already has the answer to that question: PostgreSQL with
`FORCE ROW LEVEL SECURITY` on every tenant-scoped table, a catalogue-reading test that
fails the build when a new table lacks it (`TestEveryTenantScopedTableForcesRLS`), and the
`dlp_migrate` / `dlp_app` / `dlp_system` role split. [ADR-0007](0007-events-in-postgres-for-now.md)
already commits the platform to one database so that correlation is a transaction and the
private edition has one fewer stateful component to operate.

## Decision

The patch domain (intake, approval, staged rollout, verification) is stored in `patch_*`
tables in the same PostgreSQL database, under the same forced RLS and the same role
model, and is served by the same API role of `dssone-server`. The domain code lives in
`internal/patch` and `internal/server/patch`. The separate patcher server binary is
deleted.

The patch control plane is OFF by default. It is constructed only when
`-patch-repo-dir` (env `DLP_PATCH_REPO_DIR`) is set and a sealer exists (`DLP_CA_KEK` or
`DLP_KMS_*`); otherwise the server logs that the patch control plane is disabled and a
DLP-only deployment is unchanged.

## Consequences

- One database to back up, restore and `-verify`. Patch rows inherit the tenant boundary
  rather than re-implementing it.
- The isolation gate covers patch tables automatically: a patch table without a forced
  policy fails the build.
- Patch data is subject to the same retention, audit-chain and key-sealing machinery as
  everything else.
- The DLP server binary now contains patch code even for customers who never enable it.
  The enable switch is configuration, not compilation.
- The existing patcher data is not migrated by this change; this ADR covers the new
  schema, not a data-import path.

**UNVERIFIED:** the patch migrations, the RLS gate over the new tables, and the folded
server role have not been built or run on the branch that records this decision (no Go
toolchain or PostgreSQL on the authoring host). They are deferred to CI
(`go test ./deploy`, `CI=1 go test -race -count=1 ./...`).

## Alternative rejected

**Keep the patcher's own store and run it as a second service.** It avoids touching the
DLP schema and keeps the two products independently deployable. Rejected because it
doubles the stateful surface a bank must operate and review, leaves the patch data
outside the tenant-isolation gate, and forces a second key and backup story for no
product benefit.
