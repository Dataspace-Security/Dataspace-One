# Implementation Plan — Phase 3: Port the patch domain onto Postgres + forced RLS, fold the patch server into dssone-server

Grounded in the SQLite DDL read from `internal/patch/store/db.go` (+ `users.go`, `migrate.go`, `deployments.go`, `deploy_approval.go`, `deploy_scope.go`, `catalog.go`, `audit.go`) and the host patterns in `internal/server/store` (`migrate.go`, `migrations/0002_rls.sql`, `migrations/0062_custom_detectors.sql`, `migrations/0020_deployment_key.sql`, `audit.go`, `rollout.go`, `sealed.go`, `store.go`, `isolation_test.go`, `models.go`), the Sealer in `internal/server/pki/{seal.go,signing.go}`, and the entrypoints `cmd/dssone-server/main.go` and `cmd/pmserver/main.go`.

## Environment constraint (read first)

The host has **no Go toolchain, no make, no Docker** — only `git.exe`, `cmd` built-ins, and `C:\Python313\python.exe`. `go build`, `go vet`, `go test`, and `go mod tidy` **cannot be run**. Every item is a careful source edit. **Do NOT claim the build or tests pass.** "Verify" below means the specific source-level cross-checks a human reviewer performs by reading the named files; where a Go command would normally run, the item says so and states that it is deferred to CI on a machine with the toolchain. `go.sum` reconciliation is explicitly left to CI (the go.mod header already says so).

## Scope decision (made here, grounded in the code)

- **Port only the patch DOMAIN the brief lists**: intake/quarantine, catalog, approvals, immutable repository, deployments/staged-rollout rings, verification state — plus the two tables those depend on operationally: `endpoints` (targets reference it) and a minimal deployment-target/verification set. The agent-facing auth/console/MFA/enrollment-token/acquisition/alerts/maintenance-window machinery in `internal/patch/{server,store}` is **Phases 4/6**, not Phase 3; it stays behind `dssone_patch_legacy` or is deleted only where it is pure SQLite-server glue with no Phase-3 home.
- **Tenant model**: every ported patch table is tenant-scoped (`tenant_id uuid not null references tenants(id) on delete cascade`) with a forced per-tenant RLS policy, so `TestEveryTenantScopedTableForcesRLS` passes. The one exception is the **deployment-wide bundle-signing key**, which is modelled like `deployment_key` (singleton, no `tenant_id`, no RLS, granted to `dlp_system`) per the brief's "deployment-wide signing key, distinct from per-tenant CA".
- **ID strategy**: the SQLite domain uses string business IDs (`bundle_id`, `package_id`, `deployment_id`, `endpoint_id`). On Postgres each row gets a `uuid` surrogate PK plus the original business id as a tenant-unique text column (`unique (tenant_id, <business_id>)`), matching how the host keeps `slug`/`machine_id` beside a uuid PK. Composite FKs are on `(tenant_id, id)` so cross-tenant references are structurally impossible (the pattern `TestCrossTenantForeignKeyIsRejected` enforces).
- **Audit**: the patch domain stops using its own `audit` table + triggers and calls the host `DB.AppendAudit` path (per-tenant advisory lock + `unique(tenant_id, seq)` chain). No second chain.
- **Why one approach, not two**: the alternative — keep SQLite string PKs verbatim as Postgres text PKs — was rejected because it cannot express the composite `(tenant_id, id)` FK the isolation suite requires, and because `bundles.id`/`acquisition_reports.id` rely on SQLite `AUTOINCREMENT` which Postgres spells differently per column. The surrogate-uuid approach is the one every existing host table already uses.

## SQLite → Postgres table mapping (the six domain areas)

| Area | SQLite table(s) (final shape incl. column migrations) | New Postgres table | Migration file |
| --- | --- | --- | --- |
| Intake / quarantine | `bundles`, `source_sequences` | `patch_bundles`, `patch_source_sequences` | `0064_patch_intake.sql` |
| Catalog | `packages` (+ migrated cols: `superseded_by, package_name, prerequisites, expected_ubr, exe, formats`) | `patch_packages` | `0065_patch_catalog.sql` |
| Approvals | `package_approvals`, `deployment_approvals` | `patch_package_approvals`, `patch_deployment_approvals` | `0066_patch_approvals.sql` |
| Deployments / staged-rollout rings | `deployments` (+ migrated cols), `targets` (+ migrated cols), `deployment_scope`, `endpoints` (+ migrated cols) | `patch_endpoints`, `patch_deployments`, `patch_targets`, `patch_deployment_scope` | `0067_patch_deployments.sql` |
| Immutable repository | (filesystem, content-addressed by SHA-256 in `internal/patch/repo`) — no catalog table of its own; the signed manifest bytes live on `patch_bundles.manifest`/`signature`/`key_id` | reuse `patch_bundles` columns; repository stays filesystem (`repo.Repo`) | (covered by 0064) |
| Verification state | `targets.state` (`verified`/`failed`/`lost_after_install`/`pending_reboot`/…), `targets.evidence`, `targets.health`, `targets.health_detail` | columns on `patch_targets` | (covered by 0067) |
| Bundle-signing key (deployment-wide) | n/a (offpatch kept it as PEM files) | `patch_signing_key` (singleton, sealed) | `0068_patch_signing_key.sql` |

Column-level notes carried from `migrate.go` into the new DDL:
- `patch_packages` must include every migrated column: `superseded_by text not null default ''`, `package_name text not null default ''`, `prerequisites jsonb not null default '[]'`, `expected_ubr integer not null default 0`, `exe text not null default ''`, `formats text not null default ''`.
- `patch_deployments` must include: `deadline, max_concurrent, reboot_policy ('never' default), ignore_windows bool, health_checks jsonb, operation ('install' default), auto_advance bool, keep_apps_open bool (default true), approvals_required integer (0 default), rejected_by, rejected_at, activated_at, scope_at`.
- `patch_targets` must include: `leased_until, health, health_detail, busy_tries, evidence`.
- JSON text columns (`checks`, `rings`, `health_checks`, `supersedes`, `applicability`, `vendor_signature`, `prerequisites`, `inventory`, `groups`) become `jsonb` where the code only marshals/unmarshals (keeps Postgres able to index/validate), or `text` where byte-exact round-trip matters (the signed `manifest` is `bytea`).

## Forced-RLS policy for each new tenant-scoped table

Every new `patch_*` table except `patch_signing_key` and `patch_source_sequences`-if-global gets, in its migration, exactly the 0002/0062 pattern:

```sql
alter table <t> enable row level security;
alter table <t> force row level security;
create policy tenant_isolation on <t>
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on <t> to dlp_app, dlp_system;
```

`patch_source_sequences` is **tenant-scoped** too (replay protection is per tenant), so it carries `tenant_id` and the same policy. `patch_signing_key` follows the `deployment_key` pattern instead: no `tenant_id`, no RLS, `grant select, insert, update on patch_signing_key to dlp_system; grant select to dlp_app;`.

Append-only tables: the patch domain's old `audit` table is **not** recreated (the fold uses `audit_log`). No new append-only grant revokes are needed beyond what 0002 already does for `audit_log`.

## How the patch audit folds onto the host per-tenant hash-chained audit

- Delete `internal/patch/store/audit.go` (its `audit`/`Audit`/`VerifyAudit`/`chainHash` + the `audit` table, triggers, and `meta` row in `db.go`).
- Every former `s.audit(tx, Ev{...})` call becomes a call into the host chain. In the new `internal/server/patch` service, each state-changing method runs inside `db.InTenant(ctx, tenantID, ...)` and, after its writes, calls `db.AppendAudit(ctx, store.AuditEntry{TenantID: tenantID, ActorID, ActorEmail, Action, TargetType, TargetID, Detail})`. Mapping of the old `Ev` fields to `AuditEntry` (from `models.go`): `Action→Action`, `ObjectType→TargetType`, `ObjectID→TargetID`, `Actor→ActorEmail` (and `ActorID` when the actor is a known user uuid), `Details(map)→Detail(json.RawMessage)`, `PackageID`/`Outcome`/`Failure` folded into `Detail` keys (`"package_id"`, `"outcome":"failure"`). `AppendAudit` already canonicalises `Detail`, assigns `Seq`, takes the per-tenant advisory lock, and chains `prev_hash`/`row_hash`.
- `AppendAudit` runs its own `InTenant` transaction; where the old code audited inside the same tx as the mutation, the service either (a) performs mutation and audit in one `InTenant` callback by inlining an `AppendAudit`-equivalent insert, or (b) accepts audit-after-commit. Choice: **(a)** — add an unexported `appendAuditTx(ctx, tx, AuditEntry)` in `internal/server/store/audit.go` that does the lock+chain+insert on a caller-supplied `pgx.Tx`, and have `AppendAudit` call it; the patch service then audits in the same transaction as its mutation, preserving the "audit in the same transaction as the change" invariant the offpatch docs relied on. This is the one small change to host audit code and is additive (no behaviour change to existing `AppendAudit` callers).

## New `internal/server/patch` package structure (host service style)

One package, files mirroring the host service packages (`rollout`, `enrollment`):

- `patch.go` — `type Service struct { db *store.DB; repo *repo.Repo; sealer pki.Sealer; signer *pki.SigningKey; now func() time.Time; policy Policy }`, `New(...)`, option setters. Policy (approvals-required-by-severity, separation-of-duties, deployment-approval count, deadlines) carried as a struct field, defaulted like `store.Policy` in the old server.
- `intake.go` — `IngestBundle` (replay/duplicate/catalog-conflict checks, quarantine insert) ported from `internal/patch/store/catalog.go`, now tenant-scoped and writing `patch_bundles`/`patch_packages`/`patch_source_sequences`.
- `catalog.go` — bundle/package reads, `SetPackageState` (approve/reject/revoke two-person gate, publish-to-repo before the tx, revoke-cancels-install-deployments), `PurgePackage`.
- `approvals.go` — package & deployment approval recording, the two-person rule, fresh-credential alerting folded into audit `Detail` (no separate alerts table in Phase 3).
- `deployments.go` — `CreateDeployment`, `DeploymentAction` (pause/resume/cancel/advance), targeting (`ringFor`/`applicable`/scope fix), `evaluate`/`evaluateRing` (**auto-pause on failure threshold**, auto-advance), `autoPause`, completion.
- `verify.go` — `presentOn`/`presentIn`/`appPresentOn`/`osFacts`/`evidenceLine` (tamper/verification: an install inventory never confirms counts as failure), `RollbackUnsupported`.
- `signing.go` — load/seal the deployment-wide bundle-signing `pki.SigningKey` via the host `Sealer` (see below); expose `SignManifest([]byte) []byte` and keep `.pmb` verification delegating to `internal/patch/manifest`.
- `model.go` — Go structs (`Bundle`, `Package`, `Deployment`, `Target`, `Approval`, …) with uuid + business-id fields.
- `*_test.go` — ported from the richest offpatch store tests (`p1_test.go`, `p2_test.go`, `deploy_approval_test.go`, `deploy_complete_test.go`) rewritten against `storetest` Postgres. **These run only in CI** (need real Postgres); the plan item notes that.

Replica-safety mechanism per new mutation/worker (all already match host patterns):
- **Per-tenant audit append**: `pg_advisory_xact_lock(hashtextextended(tenant_id,0))` (reused from host `AppendAudit`).
- **Deployment advance / ring promotion**: `select ... for update` on the deployment row inside `InTenant` (mirrors `AdvanceRollout`), so two replicas cannot both advance.
- **Auto-pause on failure threshold**: evaluated inside the same `InTenant` tx that records the failing agent report; the `UPDATE patch_deployments SET state='paused' WHERE deployment_id=? AND state='active'` is idempotent (second replica's update affects 0 rows).
- **Intake replay/sequence**: `patch_source_sequences` unique `(tenant_id, source)` + `insert ... on conflict (tenant_id, source) do update` and the strictly-increasing `sequence` check inside one tx.
- **Deployment sweep / unverified sweep worker**: system-scoped background sweep modelled on `maintenance.RunQuarantineSweep` — a single idempotent `UPDATE ... where ... for update skip locked`, safe on every replica. (Wire it in a later item only if it does not risk the build; otherwise leave the sweep method on the service, uncalled.)

## Bundle-signing key sealed via the existing Sealer

- `patch_signing_key` (migration `0068`) stores `public bytea not null`, `private bytea not null` (the KEK-sealed ed25519 private key), `created_at`, `retired_at`. Singleton like `deployment_key` OR keyed by `id uuid` with an "active = retired_at is null" partial unique — choose **singleton active + history**: one active key, retired rows kept (matches `tenant_signing_keys` semantics but deployment-wide).
- Seal/open with `pki.SigningKey.Seal(ctx, sealer)` / `pki.LoadSigningKey(ctx, public, sealedPrivate, sealer)` — the exact API already used for `tenant_signing_keys`. The sealer is the one `buildSealer` already constructs in `cmd/dssone-server/main.go`.
- **Add the new sealed column to `internal/server/store/sealed.go`'s `sealedColumns`** list (kind `"patch bundle signing key"`, `list`/`reseal` over `patch_signing_key`), so `Rekey`, `AllSealedValues`, and the deployment-key/preflight checks cover it — the file's own comment says a forgotten sealed column is a silent omission. This is required, not optional.

## Entrypoint fold + deletions

- **Fold the patch API role into `cmd/dssone-server`**: add `internal/server/patch` to the service wiring in `cmd/dssone-server/main.go`, constructed only when the sealer is present (like `dataset`/`fingerprint`), and expose it behind a new `-role`/module seam. **Do NOT wire it into the live default `api` handler if that risks the existing build** — structure it as a constructed-but-not-mounted service (a `patchSvc` built in `run()` and passed to `api.Options` under a new optional field, with the HTTP routes added in a follow-up phase). It must live *inside* dssone-server, never as a separate binary.
- **Delete `cmd/pmserver` entirely** (all four files) once the domain logic has its home in `internal/server/patch`. There must be no standalone patch server.
- **Delete `internal/patch/store`** (the SQLite domain) and the now-dead SQLite-server code in `internal/patch/server` after porting. Keep `internal/patch/manifest` (.pmb format + signature/hash verify), `internal/patch/repo` (filesystem repository), `internal/patch/safezip`, and `internal/patch/pki` (agent mTLS CA — Phase 6) — remove their `dssone_patch_legacy` tag only where Phase 3 now compiles them into the normal build (repo + manifest; see below).
- **Remove `modernc.org/sqlite` and its SQLite-only transitive deps from `go.mod`**: `modernc.org/sqlite`, `modernc.org/libc`, `modernc.org/mathutil`, `modernc.org/memory`, `github.com/dustin/go-humanize`, `github.com/mattn/go-isatty`, `github.com/ncruces/go-strftime`, `github.com/remyoudompheng/bigfft` (the block the go.mod header labels "Absorbed from the offpatch module … SQLite … removed in Phase 3"). Keep `filippo.io/hpke` only if `internal/patch/pki`/`manifest` still need it; verify by grep before removing. Leave `go.sum` reconciliation to CI.

## Build-tag (`dssone_patch_legacy`) removal

Remove the `//go:build dssone_patch_legacy` line (and restore the plain constraint it ANDed, if any) from the files that are now ported/active:
- `internal/patch/repo/repo.go` and `internal/patch/manifest/**` — these are depended on by the new `internal/server/patch` and must build in the normal module.
- The new `internal/server/patch/**` is written **without** any tag.
Keep the tag on, or delete outright, the not-yet-wired remnants:
- `internal/patch/server/**` and `internal/patch/store/**` — **deleted** (so the tag goes with them), except any file still needed by manifest/repo.
- `internal/patch/pki/**`, `internal/agent/patch/**`, `cmd/pmagent`, `cmd/pmctl` — **keep the tag** (Phases 4/6; do not touch cmd/pmagent or cmd/pmctl this phase).

## Isolation-test bookkeeping (build-breaking if skipped)

`internal/server/store/isolation_test.go` has a hardcoded `tenantScopedTables` slice and asserts `len(seen) == len(tenantScopedTables)`. **Every new tenant-scoped `patch_*` table must be added to that slice** or the suite fails: `patch_bundles, patch_source_sequences, patch_packages, patch_package_approvals, patch_deployment_approvals, patch_endpoints, patch_deployments, patch_targets, patch_deployment_scope`. `patch_signing_key` is **not** added (it is deployment-wide). This is a required edit in the same change as the migrations.

---

## Ordered items

- [ ] 1. Add the intake/quarantine migration.
      Create `patch_bundles` (uuid PK, `tenant_id`, business `bundle_id`, `source`, `sequence`, `key_id`, `state`, `filename`, `file_sha256`, `file_size`, `received_at`, `package_count`, `checks jsonb`, `error`, `manifest bytea`, `signature`; partial unique `(tenant_id, bundle_id) where state='validated'`; index on `(tenant_id, file_sha256)`) and `patch_source_sequences` (uuid PK or `(tenant_id, source)` PK, `tenant_id`, `source`, `last_sequence`). Both: enable+force RLS, `tenant_isolation` policy, grant to `dlp_app, dlp_system`.
      Files: `internal/server/store/migrations/0064_patch_intake.sql`
      Verify: read 0064 against `internal/patch/store/db.go` `bundles`/`source_sequences` DDL — every column present with a Postgres type; RLS block byte-matches the 0062 shape. (`go test ./internal/server/store` deferred to CI.)

- [ ] 2. Add the catalog migration.
      Create `patch_packages` with every base + migrated column (list in the Digest), uuid PK, `tenant_id`, business `package_id` unique per tenant, FK `(tenant_id, bundle_id)` → `patch_bundles(tenant_id, bundle_id)`; enable+force RLS + policy + grants.
      Files: `internal/server/store/migrations/0065_patch_catalog.sql`
      Verify: cross-check column set against `catalog.go` `packageCols` + `migrate.go` `columnMigrations` for table `packages`. CI runs the suite.

- [ ] 3. Add the approvals migration.
      Create `patch_package_approvals` (`tenant_id`, `package_id`, `approver`, `reason`, `at`, PK `(tenant_id, package_id, approver)`, FK to `patch_packages`) and `patch_deployment_approvals` (same shape keyed on `deployment_id`). RLS + policy + grants on both.
      Files: `internal/server/store/migrations/0066_patch_approvals.sql`
      Verify: compare against `users.go` `package_approvals` and `migrate.go` `deployment_approvals` DDL.

- [ ] 4. Add the deployments/targets/scope/endpoints migration.
      Create `patch_endpoints`, `patch_deployments`, `patch_targets`, `patch_deployment_scope` with all base + migrated columns (Digest lists them), composite `(tenant_id, …)` FKs between them, indexes `targets(tenant_id, endpoint_id)`, `targets(tenant_id, deployment_id, ring, state)`, `targets(tenant_id, state, leased_until)`. RLS + policy + grants on all four.
      Files: `internal/server/store/migrations/0067_patch_deployments.sql`
      Verify: cross-check against `db.go` (`deployments`, `targets`, `endpoints`), `deploy_scope.go` (`deployment_scope`), and `migrate.go` column migrations for those tables.

- [ ] 5. Add the deployment-wide bundle-signing key migration.
      Create `patch_signing_key` modelled on `0020_deployment_key.sql`: `public bytea not null`, `private bytea not null`, `created_at timestamptz default now()`, `retired_at timestamptz`; no `tenant_id`, no RLS; `grant select, insert, update on patch_signing_key to dlp_system; grant select on patch_signing_key to dlp_app;`.
      Files: `internal/server/store/migrations/0068_patch_signing_key.sql`
      Verify: header explains deployment-wide rationale; grants match `deployment_key`. Confirm it is NOT added to `tenantScopedTables`.

- [ ] 6. Register the new tenant-scoped tables in the isolation suite.
      Append the nine `patch_*` tenant-scoped table names to `tenantScopedTables` in `isolation_test.go` (not `patch_signing_key`).
      Files: `internal/server/store/isolation_test.go`
      Verify: the slice now lists every table whose migration (items 1–4) declares a `tenant_id`; count matches. CI's `TestEveryTenantScopedTableForcesRLS` is the real gate.

- [ ] 7. Add the same-transaction audit append seam to host store.
      In `internal/server/store/audit.go`, extract the lock+chain+insert body of `AppendAudit` into an unexported `appendAuditTx(ctx, tx pgx.Tx, e AuditEntry) error`; have `AppendAudit` wrap it in `InTenant`. No behaviour change for existing callers.
      Files: `internal/server/store/audit.go`
      Verify: `AppendAudit`'s externally observable behaviour is unchanged (same lock, same fields, same chain); `appendAuditTx` is exported to the `patch` service via a thin `DB` method `AppendAuditTx`. Existing `audit_test.go` still describes the same contract. CI runs `go test ./internal/server/store`.

- [ ] 8. Create the `internal/server/patch` package: model + service skeleton + signing.
      Add `model.go`, `patch.go` (`Service`, `New`, options), and `signing.go` (seal/load the deployment-wide key via `pki.SigningKey.Seal`/`LoadSigningKey`, `SignManifest`, `.pmb` verify via `internal/patch/manifest`). No build tag.
      Files: `internal/server/patch/model.go`, `internal/server/patch/patch.go`, `internal/server/patch/signing.go`
      Verify: imports resolve against existing package APIs read in exploration (`store.DB.InTenant`, `pki.Sealer`, `pki.SigningKey`, `manifest.*`); no reference to `internal/patch/store`. Build deferred to CI.

- [ ] 9. Port intake + catalog + approvals + repository publish onto the service.
      Add `intake.go`, `catalog.go`, `approvals.go`, `verify.go`: `IngestBundle`, `SetPackageState` (two-person gate, publish-before-tx to `repo.Repo`, revoke-cancels-deployments), `PurgePackage`, package/deployment approval recording, `presentOn`/verification. All mutations inside `db.InTenant` + `appendAuditTx`. Keep `repo.Publish` (filesystem) unchanged.
      Files: `internal/server/patch/intake.go`, `internal/server/patch/catalog.go`, `internal/server/patch/approvals.go`, `internal/server/patch/verify.go`
      Verify: each former `s.audit(...)` maps to an `AuditEntry` per the fold table; each SQL statement targets a `patch_*` table and carries no raw `tenant_id` predicate (RLS supplies it) except in composite inserts. CI build + ported tests.

- [ ] 10. Port deployments + staged rollout + auto-pause + verification state.
      Add `deployments.go`: `CreateDeployment`, `DeploymentAction`, targeting/scope-fix, `evaluate`/`evaluateRing`/`autoPause`/`autoAdvance`, completion; the deployment-advance path uses `select ... for update`. Add the (uncalled-for-now) system-scoped `SweepDeployments`/`SweepUnverified` modelled on `maintenance.RunQuarantineSweep`.
      Files: `internal/server/patch/deployments.go`, `internal/server/patch/sweep.go`
      Verify: auto-pause UPDATE is guarded by `state='active'`; advance takes a row lock; thresholds match `deployments.go` `evaluate`. CI build + ported `deploy_*_test.go`.

- [ ] 11. Add the signing key to the sealed-columns inventory.
      Extend `sealedColumns` in `internal/server/store/sealed.go` with `"patch bundle signing key"` (`list`/`reseal` over `patch_signing_key`, retired = `retired_at is not null`).
      Files: `internal/server/store/sealed.go`
      Verify: the new entry follows the `tenant_signing_keys` entry's shape exactly; `Rekey`/`AllSealedValues` now include it. CI runs `deploykey`/`preflight` tests.

- [ ] 12. Port the service tests against `storetest` Postgres.
      Rewrite the strongest offpatch store tests (`p1_test.go`, `p2_test.go`, `deploy_approval_test.go`, `deploy_complete_test.go`) as `internal/server/patch/*_test.go` using `storetest` fixtures and `db.InTenant`.
      Files: `internal/server/patch/intake_test.go`, `internal/server/patch/approvals_test.go`, `internal/server/patch/deployments_test.go`
      Verify: tests assert two-person rule, revoke-cancels-deployments, auto-pause threshold, verification-by-evidence. **Run only in CI** (need real Postgres); state this in the item's output.

- [ ] 13. Construct the patch service in dssone-server without risking the live build.
      In `cmd/dssone-server/main.go`, build `patchSvc` when `sealer != nil` and `repo` dir is configured, load/seal the signing key, and pass it on a new optional `api.Options` field — but do not mount new HTTP routes yet (follow-up phase). Add a short comment that routes land later.
      Files: `cmd/dssone-server/main.go`, `internal/server/api/*.go` (only the `Options` struct field)
      Verify: the new field is optional (nil-safe); default `api` role still compiles with the service unmounted. CI build.

- [ ] 14. Remove the build tag from the now-active patch support packages.
      Delete `//go:build dssone_patch_legacy` from `internal/patch/repo/repo.go` and every `internal/patch/manifest/**` file that carries it (restore any ANDed base constraint).
      Files: `internal/patch/repo/repo.go`, `internal/patch/manifest/**`
      Verify: grep shows no remaining `dssone_patch_legacy` in `repo`/`manifest`; these packages reference no `internal/patch/store`. CI build of the default module now includes them.

- [ ] 15. Delete the standalone patch server, the SQLite domain, and dead SQLite-server code.
      Remove `cmd/pmserver/**`, `internal/patch/store/**`, and the SQLite-server files in `internal/patch/server/**` whose logic now lives in `internal/server/patch` (keep nothing that still carries unported Phase-4/6 behaviour needed later — if such exists, leave it tagged and note it).
      Files: delete `cmd/pmserver/*`, `internal/patch/store/*`, dead `internal/patch/server/*`
      Verify: grep for `internal/patch/store` and `internal/patch/server` across `cmd/**` and `internal/**` returns only still-tagged Phase-4/6 references (or none). No non-test file imports the deleted packages.

- [ ] 16. Remove the SQLite dependencies from go.mod.
      Delete `modernc.org/sqlite`, `modernc.org/libc`, `modernc.org/mathutil`, `modernc.org/memory`, `github.com/dustin/go-humanize`, `github.com/mattn/go-isatty`, `github.com/ncruces/go-strftime`, `github.com/remyoudompheng/bigfft` from `go.mod`; keep `filippo.io/hpke` only if `manifest`/`pki` still import it (grep first). Leave the "Absorbed from offpatch" comment block only for anything genuinely still used.
      Files: `go.mod`
      Verify: grep the repo for each removed module path returns no import outside the deleted SQLite code. `go mod tidy` and `go.sum` reconciliation **explicitly deferred to CI** (no Go toolchain here).

## Digest

Build/test commands (from `README.md`): `make build` → `go build ./...`; `make test` → `go test ./...`; `make test-isolation` → the Postgres-backed `go test ./internal/server/store -run RLS|Tenant|Isolation`. **None can be run on this host** (no Go/make/Docker); all are deferred to CI. Today, on `phase1-rename-unify` (HEAD 9ab816a), the ported offpatch files compile only under `-tags dssone_patch_legacy`; the default module build excludes them.

Files touched:

- `internal/server/store/migrations/0064_patch_intake.sql` **(new)** — `patch_bundles`, `patch_source_sequences` + RLS. Covered in CI by `TestEveryTenantScopedTableForcesRLS`, `TestReadsAreScopedToTenant`.
- `internal/server/store/migrations/0065_patch_catalog.sql` **(new)** — `patch_packages` (cols: `package_id,bundle_id,title,vendor,kind,version,kb,product_code,severity,release_date,supersedes,applicability,file_name,size,sha256,source_url,vendor_signature,quarantine_path,state,state_reason,state_by,state_at,created_at,superseded_by,package_name,prerequisites,expected_ubr,exe,formats`) + RLS.
- `internal/server/store/migrations/0066_patch_approvals.sql` **(new)** — `patch_package_approvals`, `patch_deployment_approvals` + RLS.
- `internal/server/store/migrations/0067_patch_deployments.sql` **(new)** — `patch_endpoints`, `patch_deployments`, `patch_targets`, `patch_deployment_scope` + RLS + indexes.
- `internal/server/store/migrations/0068_patch_signing_key.sql` **(new)** — `patch_signing_key` singleton, sealed, no RLS (like `0020_deployment_key.sql`).
- `internal/server/store/isolation_test.go` — append 9 `patch_*` names to `tenantScopedTables` (func `TestEveryTenantScopedTableForcesRLS`, the `var tenantScopedTables`). Test that covers it: itself.
- `internal/server/store/audit.go` — extract `appendAuditTx(ctx, tx, AuditEntry)` from `AppendAudit`; add `DB.AppendAuditTx`. Covered by `audit_test.go`, `isolation_test.go` (`TestAppendOnlyTablesRejectUpdateAndDelete`).
- `internal/server/store/sealed.go` — add `"patch bundle signing key"` to `sealedColumns`. Covered by `deploykey`/`preflight`/`sealed` tests in CI.
- `internal/server/patch/{model,patch,signing,intake,catalog,approvals,verify,deployments,sweep}.go` **(new)** — the ported domain + service. Signatures: `New(db *store.DB, repo *repo.Repo, sealer pki.Sealer, opts Options) (*Service, error)`; `IngestBundle(ctx, tenantID, Intake) (Bundle, error)`; `SetPackageState(ctx, tenantID, actor, id, action, reason) (Package, error)`; `CreateDeployment(ctx, tenantID, actor, NewDeployment) (Deployment, error)`; `DeploymentAction(ctx, tenantID, actor, id, action, reason) (Deployment, error)`; `ApproveDeployment`/`RejectDeployment`; `SignManifest([]byte) []byte`. Tests: `internal/server/patch/*_test.go` (CI-only, Postgres).
- `cmd/dssone-server/main.go` — construct `patchSvc` when sealer+repo present; pass on `api.Options`. Covered by CI build of the `api` role.
- `internal/server/api/options.go` (or wherever `api.Options` is defined) — one new optional `Patch *patch.Service` field.
- `internal/patch/repo/repo.go`, `internal/patch/manifest/**` — drop `dssone_patch_legacy` tag. Covered by CI default-module build.
- **Deleted**: `cmd/pmserver/{main,consoleproxy,backupcmd,main_test}.go`, `internal/patch/store/**`, dead `internal/patch/server/**` (SQLite-server glue superseded by `internal/server/patch`).
- `go.mod` — remove `modernc.org/sqlite`, `modernc.org/libc`, `modernc.org/mathutil`, `modernc.org/memory`, `github.com/dustin/go-humanize`, `github.com/mattn/go-isatty`, `github.com/ncruces/go-strftime`, `github.com/remyoudompheng/bigfft`; re-evaluate `filippo.io/hpke`. `go.sum` reconciliation deferred to CI.

Untouched by this phase (stated so a later phase picks them up): `cmd/pmagent`, `cmd/pmctl`, `internal/agent/patch/**`, `internal/patch/pki/**` — remain behind `dssone_patch_legacy`, slated for Phases 4/6.
