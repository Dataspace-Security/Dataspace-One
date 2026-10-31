# Implementation Plan — Phase 5: Superadmin Plane

Turns the thin `-platform-admin-token` seam into a full superadmin plane (feature/price
catalogue admin, entitlement grant/revoke, tenant lifecycle, global kill switch, platform
audit) for both products, in SaaS and on-prem, behind the existing `platformAuthorized`
guard. Single branch `phase1-rename-unify`, single commit whose subject starts `Phase 5:`.

## Environment & verification reality (read first)

This is a locked-down Windows host: **NO Go toolchain, NO make, NO Docker, unstable shell.**
Do all work with file tools and (if needed) Python. **Do NOT run `go build`/`go vet`/
`go test`/`go mod tidy`, and the plan/report must NOT claim the build or tests pass.** A
clean diff is not a green build. "Verify" lines below name the CI command a reviewer will
run off-host; on this host, verification is a careful source cross-check against the named
pattern file. Keep git to a minimal non-interactive `git add <named files>` (never `-A`) +
one `git commit`. Do NOT create a branch or worktree; do NOT merge to main; do NOT push.

The exact CI commands the implementer must record verbatim in `report.md`:
- Build: `go build ./...`
- Billing unit tests: `go test ./internal/server/billing`
- License unit tests: `go test ./internal/license`
- API unit tests: `go test ./internal/server/api`
- Store/RLS isolation suite (Postgres, testcontainers or `DLP_TEST_DATABASE_URL`):
  `go test ./internal/server/store` — includes `TestEveryTenantScopedTableForcesRLS`.
- Whole suite: `go test ./...` (and `make test` / `make test-isolation` if a Makefile wraps these).

## Design decisions (grounded in the code read)

- **One auth seam, extended, never weakened.** Every new route is registered with
  `s.mux.HandleFunc` (not `s.authenticated`) and calls `s.platformAuthorized(w, r)` first —
  exactly as `handlePlatformSuspend`/`platformOp` do today (`internal/server/api/account.go`).
  No new token, no tenant session, no console role. New routes live under `/api/v1/platform/…`.
- **Platform audit is a NEW deployment-wide table, not the per-tenant chain.** Today
  `auditAsPlatform` writes a cross-tenant platform act into the *named tenant's* hash chain
  (`DB.AppendAudit`, keyed by `tenant_id`). That is wrong for acts that name no tenant
  (catalogue edits, kill switch) and muddies the per-tenant chain for those that do. Phase 5
  adds a `platform_audit` table that is deployment-wide — **no `tenant_id`, no RLS**, modelled
  exactly on `deployment_key` (0020) / `patch_signing_key` (0068) / `feature_prices` (0069):
  `grant select, insert on platform_audit to dlp_system; grant select on platform_audit to dlp_app;`
  It carries its own hash chain (single global chain; `prev_hash`/`row_hash` reusing the
  `audit.go` length-prefixed hashing discipline) so the platform log is itself tamper-evident.
  The affected tenant (when there is one) is recorded as a *column* (`target_tenant uuid null`),
  not as the chain key. This keeps separation of duty: a superadmin act is never attributable
  to a tenant principal and never alters a tenant's own evidence chain. **It must NOT be added
  to `tenantScopedTables`** in `isolation_test.go` (it has no `tenant_id`, like 0069/0068/0020).
- **Fold, don't fork, tenant lifecycle.** The four existing `/api/v1/account/{suspend,
  unsuspend,payment-failed,payment-recovered}` routes stay exactly where they are and keep
  working (owners/dunning depend on them). Phase 5 *adds* `create-tenant` and `seat-ceiling`
  as new platform acts and re-audits all superadmin acts onto `platform_audit` in addition to
  the existing tenant-chain entry the account ops already write (the account ops keep their
  tenant-chain entry so an owner still sees "suspended by Dataspace"; they gain a platform-log
  entry too). New lifecycle handlers reuse `DB.CreateTenant` (tenants.go) and the slug→id
  `InSystem` update pattern from `SuspendTenant` (account.go).
- **Price source selector (matches Phase 4's `PriceSource` seam).** `billing/resolution.go`
  already defines `PriceSource` and `CataloguePrices`. Phase 5 adds two concrete sources: a
  **DB catalogue source** over `feature_prices` (SaaS, live) and a **licence-grant source**
  over `license.Grant.Prices` (on-prem). A small selector chooses the licence source when a
  dslic2 licence is configured and the DB catalogue otherwise — the on-prem authority is the
  signed licence, never the live table. Entitlement reads follow the same rule: on-prem,
  entitled paid features come from the grant's `PaidFeatures` and the seat ceiling from
  `Grant.Seats`; SaaS, from `tenant_entitlements`.
- **Kill switch at feature/product granularity.** A platform-wide force-disable stored in a
  new deployment-wide `feature_kill_switches` table (no `tenant_id`, no RLS, same grant
  pattern). It is consulted as a final override in `billing.EffectiveFeatures` resolution: a
  killed feature/product is off everywhere regardless of entitlement or assignment — mirroring
  the enforcement kill-switch concept but at feature granularity. Reported to tenants via the
  existing `GET /api/v1/account` features map (a killed feature reads as off there).
- **CRUD over the catalogue stays system-role writes.** `feature_prices` is already
  `grant select,insert,update … to dlp_system`; the superadmin handlers write through the
  system pool (`InSystem`), read through either pool, exactly as the migration comment intends.
- **dssonectl mirroring: defer.** The brief allows CLI mirroring only "if clean". Adding CLI
  subcommands expands scope across another binary with no way to test here; it is recorded for
  Phase 6 (see Deferred). The HTTP surface is the deliverable.
- **Migration numbering.** Next free numbers are **0073+** (0072 is the last). One migration
  per new table, in dependency order: `0073_platform_audit.sql`, `0074_feature_kill_switches.sql`.
  Both deployment-wide (no RLS), both absent from `tenantScopedTables`.
- **Two Phase-4 review notes fold in cleanly here** (both in scope; see items 9 and 10).

---

- [ ] 1. Read the platform seam and audit discipline before writing anything.
      Read `internal/server/api/account.go` (`platformAuthorized`, `platformOp`,
      `auditAsPlatform`, `platformRequest`), `internal/server/api/server.go` route block around
      the `/api/v1/account/*` lines, `internal/server/store/account.go` (`SuspendTenant` et al,
      the slug→id `InSystem` pattern), `internal/server/store/audit.go` (`AppendAuditTx`,
      `auditRowHash`, `canonicalJSON`, `genesisHash`), and `internal/server/store/migrations/
      0069_feature_catalogue.sql` + `0020_deployment_key.sql` (the no-RLS pattern).
      Files: none (read only).
      Verify: no command; this is orientation. Confirm the `platformAuthorized` signature and
      the `HandleFunc` (not `authenticated`) registration style before item 7.

- [ ] 2. Add migration `0073_platform_audit.sql` — the deployment-wide platform audit chain.
      Deployment-wide table, **no `tenant_id`, no RLS**, modelled on `0020_deployment_key.sql`
      grants: columns `id uuid primary key`, `seq bigint not null`, `occurred_at timestamptz
      not null default now()`, `actor text not null default 'platform'`, `action text not null`,
      `target_type text`, `target_id text`, `target_tenant uuid` (nullable — the affected tenant
      when the act names one), `detail jsonb not null default '{}'`, `prev_hash bytea not null`,
      `row_hash bytea not null`, `unique (seq)`. Append-only: `grant select, insert on
      platform_audit to dlp_system; grant select on platform_audit to dlp_app;` (no update/delete,
      mirroring how `audit_log` grants deny update/delete to app). Header comment explains why it
      is deployment-wide and distinct from the per-tenant chain (separation of duty).
      Files: `internal/server/store/migrations/0073_platform_audit.sql`
      Verify (CI): `go test ./internal/server/store` — `TestEveryTenantScopedTableForcesRLS`
      must still pass, which it will only if this table has no `tenant_id` AND is not expected
      in `tenantScopedTables`. Source check: diff the grant stanza against `0069`/`0020`.

- [ ] 3. Add migration `0074_feature_kill_switches.sql` — the global kill switch.
      Deployment-wide, **no `tenant_id`, no RLS**, same grant pattern as 0073/0069. Columns:
      `product text not null check (product in ('dlp','patcher'))`, `feature text not null`
      (use a sentinel `'*'` to kill an entire product, or a specific feature name),
      `reason text`, `created_at timestamptz not null default now()`,
      `primary key (product, feature)`. `grant select, insert, update, delete on
      feature_kill_switches to dlp_system; grant select on feature_kill_switches to dlp_app;`
      (a kill switch is lifted, so delete is allowed, unlike the audit table).
      Files: `internal/server/store/migrations/0074_feature_kill_switches.sql`
      Verify (CI): `go test ./internal/server/store`; isolation suite unaffected (no `tenant_id`).
      Source check: constraint/grant stanza matches 0069's column + 0020's grant discipline.

- [ ] 4. Confirm the two new tables are NOT registered as tenant-scoped.
      Do NOT touch `tenantScopedTables` in `internal/server/store/isolation_test.go` — both new
      tables are deployment-wide. The test asserts `len(seen) == len(tenantScopedTables)`;
      because neither table has a `tenant_id`, neither appears in `seen`, so the slice must stay
      unchanged. Add a one-line comment next to the existing `feature_prices`/`deployment_key`
      note recording that `platform_audit` and `feature_kill_switches` are also deliberately
      deployment-wide and absent.
      Files: `internal/server/store/isolation_test.go` (comment only).
      Verify (CI): `go test ./internal/server/store` — the length assertion still holds.

- [ ] 5. Add the platform-audit store methods in a new `internal/server/store/platform_audit.go`.
      `PlatformAuditEntry` struct (ID, Seq, OccurredAt, Actor, Action, TargetType, TargetID,
      TargetTenant *uuid.UUID, Detail json.RawMessage, PrevHash, RowHash). Methods:
      `AppendPlatformAudit(ctx, PlatformAuditEntry) (PlatformAuditEntry, error)` — runs under
      `InSystem`, takes a global advisory lock (`pg_advisory_xact_lock` over a constant key,
      not a tenant id), reads the chain head (`select seq,row_hash from platform_audit order by
      seq desc limit 1`), computes `row_hash` with a length-prefixed hasher copied from
      `auditRowHash` (include `target_tenant`), inserts; `ListPlatformAudit(ctx, filter)` and
      `VerifyPlatformAuditChain(ctx)` mirroring `audit.go`'s list/verify. Reuse
      `canonicalJSON` and `genesisHash` from `audit.go` (same package).
      Files: `internal/server/store/platform_audit.go`
      Verify (CI): `go test ./internal/server/store`. Add `platform_audit_test.go` in item 13.

- [ ] 6. Add the catalogue, entitlement, kill-switch, and seat store methods in
      `internal/server/store/platform.go`.
      Catalogue CRUD over `feature_prices` (all `InSystem` for writes, read either pool):
      `ListFeaturePrices(ctx) ([]FeaturePrice, error)`, `UpsertFeaturePrice(ctx, FeaturePrice)`,
      `DeleteFeaturePrice(ctx, product, feature)`. Entitlement from the platform side (already
      have `SetTenantEntitlement`/`TenantEntitlement` in entitlements.go — reuse them; add
      nothing new unless a by-slug resolver is needed, in which case add
      `TenantIDBySlug(ctx, slug) (uuid.UUID, error)` via `InSystem`). Kill switch:
      `ListKillSwitches(ctx)`, `SetKillSwitch(ctx, product, feature, reason)`,
      `ClearKillSwitch(ctx, product, feature)`. Seat ceiling override reuses
      `SetTenantEntitlement` (the `Seats` field). Create tenant reuses `DB.CreateTenant`
      (tenants.go). This file only moves rows; it copies the `InSystem` idiom from
      `feature_prices` grants and `account.go`.
      Files: `internal/server/store/platform.go`
      Verify (CI): `go test ./internal/server/store`.

- [ ] 7. Add the superadmin HTTP handlers in a new `internal/server/api/platform.go`.
      Every handler calls `s.platformAuthorized(w, r)` first and, on success, records the act via
      a new `s.auditPlatformAct(r, action, targetTenant, detail)` helper that calls
      `s.db.AppendPlatformAudit` (item 5). Handlers (all `POST`/`GET`/`PUT`/`DELETE` as noted):
      (a) catalogue — `GET/PUT/DELETE /api/v1/platform/features` and
      `/api/v1/platform/features/{product}/{feature}` (CRUD over feature_prices, mark default
      vs paid, set price); (b) entitlement — `POST /api/v1/platform/entitlements/grant` and
      `/revoke` (tenant by slug in body, writes `tenant_entitlements` via `SetTenantEntitlement`),
      `PUT /api/v1/platform/entitlements/seats` (seat ceiling); (c) lifecycle —
      `POST /api/v1/platform/tenants` (create via `CreateTenant`), plus the existing suspend/
      unsuspend/payment routes stay as-is; (d) kill switch — `GET/POST/DELETE
      /api/v1/platform/kill-switch`. Reuse `decodeJSON`, `writeJSON`, `writeError`, `s.fail`,
      and the `platformRequest`-style body decoding from account.go. On-prem: when a licence is
      configured, catalogue/entitlement **writes** return 409/400 "governed by licence" (the
      authority is the signed dslic2 licence, not the live table) — decide the exact code in the
      handler and justify in a comment; reads still work.
      Files: `internal/server/api/platform.go`
      Verify (CI): `go test ./internal/server/api`. Tests added in item 12.

- [ ] 8. Register the new routes and add the price-source selector + kill-switch override in billing.
      In `internal/server/api/server.go` routes(), add the `/api/v1/platform/…` routes with
      `s.mux.HandleFunc(…, s.handlePlatform…)` (NOT `s.authenticated`), grouped under a comment
      that says they are guarded by `platformAuthorized`, mirroring the `/api/v1/account/*`
      block. In `internal/server/billing/resolution.go` add `DBPrices`/`LicensePrices`
      `PriceSource` implementations' *shapes* are pure (no store/license import) — keep the
      concrete store-backed and licence-backed sources in `internal/server/store` and the api/
      wiring layer respectively, and add a `KillSet` parameter (a `map[Feature]bool` /
      product-level set) threaded into `EffectiveFeatures` so a killed feature/product resolves
      to off regardless of entitlement/assignment. Keep `resolution.go` free of store/license
      imports (the Phase-4 invariant): the kill set is passed in as plain data, the same way
      assignments and the entitlement view are.
      Files: `internal/server/api/server.go`, `internal/server/billing/resolution.go`
      Verify (CI): `go build ./...`; `go test ./internal/server/billing`; `go test ./internal/server/api`.

- [ ] 9. Fix Phase-4 note (a): trial-of-starter over-grant, as a forward data migration.
      The 0072 data migration already ran and is committed; do not rewrite history. Add
      `0075_fix_trial_of_starter.sql` that narrows any trial-of-starter entitlement to match
      plan-era `billing.Allows` (a trial whose `pending_plan = 'starter'` gets none of the five
      gated features). Make it idempotent and scoped precisely to `plan='trial' AND
      pending_plan='starter'` DLP entitlements seeded with the five features. Comment why a
      forward migration, not an edit to 0072.
      Files: `internal/server/store/migrations/0075_fix_trial_of_starter.sql`
      Verify (CI): `go test ./internal/server/store`. Source check: the WHERE clause mirrors the
      `EffectivePlan`/`Allows` logic in `internal/server/billing/entitlements.go`.

- [ ] 10. Fix Phase-4 note (b): patcher group substring over-match in `MeterFeature`.
      In `internal/server/store/entitlements.go`, the patcher branch uses
      `position(a.target_id in e.groups) > 0`, which over-counts when one group id is a substring
      of another. Replace with a delimiter-aware match against the opaque `groups` TEXT column
      (e.g. match against the padded/split form so `g1` does not match inside `g12`), preserving
      the existing distinct-count semantics and the `retired_at = ''` live filter. Keep the DLP
      branch unchanged.
      Files: `internal/server/store/entitlements.go`
      Verify (CI): `go test ./internal/server/store` (`MeterFeature` coverage). Add a case in
      item 13 asserting `g1` does not match `g12`.

- [ ] 11. Wire the on-prem licence price/entitlement authority through the api assembly.
      Where the console `Options`/`New` builds the billing resolution inputs (and where the
      licence is already loaded — see `internal/server/api/server.go` `licensing` field and
      `cmd/dssone-server/main.go` licence wiring), select the licence-backed `PriceSource` and
      entitlement/seat values from the dslic2 `license.Grant` when a licence is configured, and
      the DB catalogue / `tenant_entitlements` otherwise. Do not change `dslic1`/`dslic2`
      signing. Use `License.ToDLPGrant()` for the dslic1-compat path already present in
      `internal/license/v2.go`.
      Files: `internal/server/api/platform.go` (or a small `internal/server/api/pricesource.go`),
      `cmd/dssone-server/main.go` (pass the loaded grant/flag through `Options`).
      Verify (CI): `go build ./...`; `go test ./internal/server/api`; `go test ./internal/license`.

- [ ] 12. Add API tests for the superadmin plane.
      New `internal/server/api/platform_test.go` following `account_test.go`/`status_test.go`
      fixtures: (a) unconfigured token → 503; (b) wrong/absent `X-Platform-Token` → 401; (c)
      throttle after 20/5min (reuse the pattern in `status_test.go`); (d) catalogue CRUD happy
      path and that a tenant console session is refused (not a console role); (e) grant/revoke
      writes `tenant_entitlements` and reflects in `GET /api/v1/account` features; (f) kill
      switch forces a feature off in the account features map; (g) every successful act writes a
      `platform_audit` row and none into a tenant chain.
      Files: `internal/server/api/platform_test.go`
      Verify (CI): `go test ./internal/server/api`.

- [ ] 13. Add store tests for the platform audit chain, catalogue, kill switch, and the meter fix.
      New `internal/server/store/platform_audit_test.go` (append + `VerifyPlatformAuditChain`
      intact, append-only grants reject update/delete for `dlp_app`, mirroring
      `TestAppendOnlyTablesRejectUpdateAndDelete`) and `platform_test.go` (catalogue CRUD, kill
      switch set/clear, seat override) and a `MeterFeature` case proving `g1` ≠ `g12`.
      Files: `internal/server/store/platform_audit_test.go`, `internal/server/store/platform_test.go`
      Verify (CI): `go test ./internal/server/store` incl. the isolation suite.

- [ ] 14. Update operator docs for the new flag surface and platform routes.
      Document the `/api/v1/platform/…` routes and the platform-audit/kill-switch behaviour in
      `docs/features/14-account-lifecycle.md` (extend the "Platform operations" section) and the
      `-platform-admin-token` row in `docs/PRODUCTION_CHECKLIST.md` (same token now guards the
      superadmin plane, not just suspend/unsuspend). No new flag unless item 11 needs one; if it
      does, document it there.
      Files: `docs/features/14-account-lifecycle.md`, `docs/PRODUCTION_CHECKLIST.md`
      Verify: prose only; source-check cross-references resolve.

- [ ] 15. Write the honest UNVERIFIED report.
      `report.md` must state plainly: no Go toolchain/make/Docker on this host, so build and
      tests were NOT run; list the exact CI commands from the top of this plan; list every file
      added/changed; note the two Phase-4 findings are addressed (items 9, 10); note dssonectl
      mirroring deferred to Phase 6.
      Files: `.agents/tasks/phase5-superadmin-plane/report.md`
      Verify: the report claims nothing about a passing build; commands match this plan.

- [ ] 16. Stage the named files and make the single Phase 5 commit.
      `git add` ONLY the files touched above, by name (never `-A`). One commit on
      `phase1-rename-unify` whose message starts `Phase 5:`. Do NOT branch, merge, or push.
      Files: none (git).
      Verify: `git show --stat HEAD` lists exactly the intended files and the subject starts
      `Phase 5:`. A clean diff is NOT a green build — the report says so.

## Deferred to Phase 6

- **dssonectl admin subcommands** mirroring the platform routes — not done here because it
  expands scope to another binary with no local way to test; the HTTP surface is sufficient
  and is the brief's primary ask.

## Digest

Build/test commands (CI only; cannot run on this host): `go build ./...`,
`go test ./internal/server/store` (incl. `TestEveryTenantScopedTableForcesRLS`),
`go test ./internal/server/billing`, `go test ./internal/server/api`,
`go test ./internal/license`, `go test ./...`. No test is known to pass or fail on this
host because none was run; Phase 4 is committed and was APPROVED as the green base.

### New files

- `internal/server/store/migrations/0073_platform_audit.sql` — deployment-wide, no `tenant_id`,
  no RLS; append-only grants `select,insert` to `dlp_system`, `select` to `dlp_app`
  (pattern: `0069_feature_catalogue.sql` columns + `0020_deployment_key.sql` grants; append-only
  like `audit_log`). Covered by `TestEveryTenantScopedTableForcesRLS` (must NOT appear in
  `tenantScopedTables`) and item 13's `platform_audit_test.go`.
- `internal/server/store/migrations/0074_feature_kill_switches.sql` — deployment-wide, no RLS;
  `primary key (product, feature)`; grants `select,insert,update,delete` to `dlp_system`,
  `select` to `dlp_app`. Covered by item 13's `platform_test.go`.
- `internal/server/store/migrations/0075_fix_trial_of_starter.sql` — forward data migration
  narrowing trial-of-starter entitlements to match `billing.Allows`; idempotent. Covered by
  item 13 / isolation suite.
- `internal/server/store/platform_audit.go` — `PlatformAuditEntry`, `AppendPlatformAudit`
  (InSystem + global advisory lock + length-prefixed `row_hash` copied from `audit.go`'s
  `auditRowHash`, reusing `canonicalJSON`/`genesisHash`), `ListPlatformAudit`,
  `VerifyPlatformAuditChain`. Test: `platform_audit_test.go`.
- `internal/server/store/platform.go` — catalogue CRUD over `feature_prices`
  (`ListFeaturePrices`/`UpsertFeaturePrice`/`DeleteFeaturePrice`, all `InSystem` writes),
  kill-switch methods (`ListKillSwitches`/`SetKillSwitch`/`ClearKillSwitch`), optional
  `TenantIDBySlug`. Reuses existing `SetTenantEntitlement`/`TenantEntitlement`/`CreateTenant`.
  Test: `platform_test.go`.
- `internal/server/api/platform.go` — superadmin handlers, each gated by the existing
  `platformAuthorized(w,r)` and auditing via a new `auditPlatformAct` → `AppendPlatformAudit`.
  On-prem writes refused (authority = signed dslic2 licence). Test: `platform_test.go`.
- `internal/server/api/platform_test.go`, `internal/server/store/platform_audit_test.go`,
  `internal/server/store/platform_test.go` — see items 12/13.
- `.agents/tasks/phase5-superadmin-plane/report.md` — the UNVERIFIED report.

### Changed files

- `internal/server/api/server.go` — add `/api/v1/platform/…` routes via `HandleFunc`
  (NOT `authenticated`), mirroring the `/api/v1/account/*` block registered around the
  `s.mux.HandleFunc("POST /api/v1/account/suspend", s.handlePlatformSuspend)` lines. No existing
  route removed.
- `internal/server/billing/resolution.go` — thread a kill-switch set into `EffectiveFeatures`
  as plain data so a killed feature/product resolves off; keep the file free of store/license
  imports (Phase-4 purity invariant). Covered by `go test ./internal/server/billing`.
- `internal/server/store/entitlements.go` — `MeterFeature` patcher branch: replace
  `position(a.target_id in e.groups) > 0` with a delimiter-aware match (Phase-4 note b). DLP
  branch unchanged. Covered by the new `MeterFeature` case in `platform_test.go`.
- `internal/server/store/isolation_test.go` — comment only: record that `platform_audit` and
  `feature_kill_switches` are deployment-wide and deliberately absent from `tenantScopedTables`;
  the `len(seen) == len(tenantScopedTables)` assertion is unchanged and must stay green.
- `cmd/dssone-server/main.go` — pass the loaded dslic2 grant / licence-configured flag through
  console `Options` so the api layer selects the licence-backed price/entitlement source on-prem
  (item 11). The `-platform-admin-token` flag itself is unchanged.
- `docs/features/14-account-lifecycle.md`, `docs/PRODUCTION_CHECKLIST.md` — document the
  superadmin plane behind the same `-platform-admin-token`.

### Key patterns to follow (what was read)

- Platform auth + audit + route style: `internal/server/api/account.go`
  (`platformAuthorized`, `platformOp`, `auditAsPlatform`), `internal/server/api/status.go`
  (`statusAdminOr401`), and the `/api/v1/account/*` + `/api/v1/status/*` `HandleFunc` blocks in
  `internal/server/api/server.go`.
- No-RLS deployment-wide table: `0020_deployment_key.sql`, `0068_patch_signing_key.sql`,
  `0069_feature_catalogue.sql`. Forced-RLS gate: `isolation_test.go`
  `TestEveryTenantScopedTableForcesRLS` + `tenantScopedTables`.
- Hash-chained append-only audit: `internal/server/store/audit.go`
  (`AppendAuditTx`, `auditRowHash`, `canonicalJSON`, `genesisHash`, `VerifyAuditChain`) and the
  append-only grant test `TestAppendOnlyTablesRejectUpdateAndDelete`.
- Billing resolution purity + `PriceSource` seam: `internal/server/billing/resolution.go`,
  `products.go`; worker entitlement gate `TenantAllows` in `billing/entitlements.go`.
  On-prem licence grant + prices: `internal/license/v2.go` (`Grant`, `Grant.Prices`,
  `License.ToDLPGrant`).
- Store idioms: `InSystem`/`InTenant` and `NewID` in `internal/server/store/store.go`;
  slug→id system updates in `account.go`; tenant creation `CreateTenant` in `tenants.go`;
  entitlement upserts in `entitlements.go`.
