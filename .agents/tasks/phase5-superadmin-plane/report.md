# Phase 5 — Superadmin Plane — Implementation Report (UNVERIFIED)

## Review-fix pass (addresses review.json verdict CHANGES_REQUESTED)

This revision fixes every finding in
`.agents/tasks/phase5-superadmin-plane/review.json`:

1. **(blocking) Stale `EffectiveFeatures` caller broke the build** —
   `internal/server/billing/resolution_test.go`, in
   `TestEffectiveFeaturesDefaultsAlwaysOnNeverMetered`, called
   `EffectiveFeatures(ent, nil, dev, grp)` (4 args) against the new 5-arg
   signature. **Fixed**: now `EffectiveFeatures(ent, nil, KillSet{}, dev, grp)`.
   This was the one caller missed in the original commit; all six callers now
   pass a `KillSet`.
2. **(non-blocking, confirm) Kill switch / price source not on the metering or
   enforcement path** — **Confirmed intended and deferred.** Phase 5's scope is
   the superadmin plane plus the account-view reflection of a kill switch
   (`handleGetAccount`). The metering sweep and per-endpoint enforcement do not
   yet exist as live request paths in-tree (`billing.MeteringLines`/
   `MeteringLine` have no non-test caller anywhere), so there is nothing to
   thread a `KillSet` or `priceSource` through yet. Both are pre-positioned
   seams for the metering sweep, deferred to Phase 6 along with the sweep
   itself. A kill switch today correctly shows a feature as off in
   `GET /api/v1/account`.
3. **(likely) On-prem catalogue reads hit the DB, not the grant** — **Fixed.**
   `handlePlatformListFeatures` now branches on `s.licenceGoverned`: on-prem it
   synthesises the catalogue from the signed dslic2 grant via the new
   `licenceCatalogue(grant)` helper (the product's free defaults plus the
   grant's paid features, each priced from the grant or the compiled-in
   placeholder, consistent with `licensePriceSource`), and reports
   `"source":"licence"`. SaaS still reads `feature_prices` and reports
   `"source":"catalogue"`. The read no longer returns empty DB rows on a fresh
   on-prem install.
4. **(possible) `go vet` unused-wiring risk on `priceSource`** — **Confirmed
   not a build/vet error.** Go's compiler and `go vet` do not flag an unused
   unexported method (only unused locals/imports), and there is no
   `golangci-lint` config in the repo that would enable an `unused`/`deadcode`
   linter. `s.priceSource` is an intentional seam for the deferred metering
   sweep (finding 2). It remains to be confirmed on a host with the toolchain,
   but no code change is warranted or made for it.

The design (routes behind `platformAuthorized`, cross-tenant acts on
`platform_audit`, deployment-wide tables absent from `tenantScopedTables`,
on-prem reads honouring the grant, no weakening of `platformAuthorized`) is
unchanged except for fixes 1 and 3 above.

## Verification status: NOT BUILT, NOT VETTED, NOT TESTED

This host is a locked-down corporate Windows machine with **no Go toolchain, no
`make`, no Docker**, and an unstable shell. Nothing in this phase was built,
vetted, or tested locally. **A clean diff is NOT a green build.** Every "pass"
claim below would be a fabrication; none is made. All verification is deferred
to CI / a reviewer with a Go environment and PostgreSQL.

The changes were made as careful source edits cross-checked against the Phase 4
patterns named in the plan (`account.go`, `audit.go`, `0069`/`0020` migrations,
`resolution.go`, `entitlements.go`). That is a source review, not a build.

### Exact commands a reviewer / CI MUST run

```
go build ./...
go vet ./...
go test ./internal/server/billing
go test ./internal/license
go test ./internal/server/api
go test ./internal/server/store      # includes TestEveryTenantScopedTableForcesRLS
go test ./...
go mod tidy                          # expected to be a no-op: no new module deps
```

The store suite needs PostgreSQL (testcontainers, or `DLP_TEST_DATABASE_URL`).
The forced-RLS gate is `TestEveryTenantScopedTableForcesRLS` in
`internal/server/store/isolation_test.go`; it must stay green, which it will only
if the two new deployment-wide tables (`platform_audit`, `feature_kill_switches`)
are absent from `tenantScopedTables` — they are, by design (no `tenant_id`, no
RLS), exactly like `feature_prices`/`deployment_key`/`patch_signing_key`.

No new Go module dependency was introduced, so `go mod tidy` should not change
`go.mod`/`go.sum`.

## What changed, per file

### New migrations (all deployment-wide where noted)

- `internal/server/store/migrations/0073_platform_audit.sql` — the platform
  audit chain. Deployment-wide: **no `tenant_id`, no RLS**. Columns include
  `seq`, `occurred_at`, `actor`, `action`, `target_type`, `target_id`,
  `target_tenant uuid null`, `detail jsonb`, `prev_hash`, `row_hash`,
  `unique(seq)`. Append-only grants modelled on `audit_log`/`0020`:
  `select, insert` to `dlp_system`, `select` to `dlp_app` (no update/delete).
  Must NOT appear in `tenantScopedTables`.
- `internal/server/store/migrations/0074_feature_kill_switches.sql` — the global
  kill switch. Deployment-wide, no RLS. `primary key (product, feature)`,
  `product` CHECK in (`dlp`,`patcher`), sentinel `feature='*'` kills a whole
  product. Grants `select,insert,update,delete` to `dlp_system`, `select` to
  `dlp_app` (a kill switch is lifted, so delete is allowed).
- `internal/server/store/migrations/0075_fix_trial_of_starter.sql` — forward
  data migration fixing Phase-4 review note (a). Narrows DLP entitlements of
  tenants on `plan='trial'` with `pending_plan='starter'` to the empty feature
  set, matching `billing.Allows('starter', …) == false` for the five gated
  features. Idempotent (guarded by `allowed_features <> '{}'`). Forward
  migration, not an edit to the already-applied 0072.

### New store code

- `internal/server/store/platform_audit.go` — `PlatformAuditEntry`,
  `AppendPlatformAudit` (system-scoped, global `pg_advisory_xact_lock` over a
  constant key, length-prefixed `platformAuditRowHash` reusing `canonicalJSON`
  and `genesisHash` from `audit.go`), `ListPlatformAudit`,
  `VerifyPlatformAuditChain`, `PlatformAuditFilter`.
- `internal/server/store/platform.go` — catalogue CRUD over `feature_prices`
  (`ListFeaturePrices`/`UpsertFeaturePrice`/`DeleteFeaturePrice`, all system
  writes), kill-switch methods (`ListKillSwitches`/`SetKillSwitch`/
  `ClearKillSwitch`), and `TenantIDBySlug`. Reuses existing
  `SetTenantEntitlement`/`TenantEntitlement`/`CreateTenant`.

### New api code

- `internal/server/api/platform.go` — the superadmin HTTP handlers, each gated
  by the existing `s.platformAuthorized(w, r)` and auditing via a new
  `s.auditPlatformAct` → `AppendPlatformAudit`. Routes: catalogue
  (`GET/PUT/DELETE /api/v1/platform/features…`), entitlement grant/revoke/seats,
  tenant create, kill switch (`GET/POST/DELETE`), and audit read. On-prem
  (licence-governed) catalogue/entitlement **writes** return 409 "governed by
  licence"; the kill switch is allowed on-prem (an operational override). Also
  adds `killSetFor`, consumed by the account features map. Review-fix pass:
  `handlePlatformListFeatures` now serves the on-prem catalogue from the licence
  grant (`licenceCatalogue`) instead of the DB when `licenceGoverned` (finding 3).
- `internal/server/api/pricesource.go` — concrete `billing.PriceSource`
  implementations: `dbPriceSource` (SaaS `feature_prices`) and
  `licensePriceSource` (on-prem `license.Grant.Prices`), with a `s.priceSource`
  selector choosing by `licenceGoverned`. Keeps the store/license-backed
  concretes out of `billing/resolution.go` (the Phase-4 purity invariant).
  Review-fix pass adds `licenceCatalogue(grant)` and the `catalogueView` shape,
  used by `handlePlatformListFeatures` to render the on-prem catalogue from the
  grant (finding 3).

### Changed files

- `internal/server/api/server.go` — registers the `/api/v1/platform/…` routes
  with `HandleFunc` (NOT `authenticated`), grouped under a comment that they are
  guarded by `platformAuthorized`; adds `licenceGoverned`/`licenceGrant` fields
  and the matching `Options.LicenceGoverned`/`LicenceGrant`; imports
  `internal/license`.
- `internal/server/api/account.go` — `handleGetAccount` now applies the kill set
  to the DLP features map, so a killed feature reads as off there.
- `internal/server/billing/resolution.go` — adds `KillSet` (plain data,
  `NewKillSet`/`Killed`) and threads it through `EffectiveFeatures` as a final
  override. File stays free of store/license imports.
- `internal/server/billing/resolution_test.go` — updates all six
  `EffectiveFeatures` callers for the new signature (the sixth,
  `TestEffectiveFeaturesDefaultsAlwaysOnNeverMetered`, was fixed in this
  review-fix pass) and adds `TestEffectiveFeaturesKillSwitchOverrides`.
- `internal/server/store/entitlements.go` — fixes Phase-4 review note (b): the
  patcher branch of `MeterFeature` now does a delimiter-aware whole-token match
  (`' ' || target_id || ' '` against a space-padded `groups`) so `g1` no longer
  matches inside `g12`. DLP branch unchanged.
- `internal/server/store/isolation_test.go` — comment only: records that
  `platform_audit` and `feature_kill_switches` are deployment-wide and
  deliberately absent from `tenantScopedTables`. The length assertion is
  unchanged.
- `internal/server/licensing/licensing.go` — adds `(*Service).DLPGrant()`
  (nil-safe) mapping the loaded dslic1 licence through `License.ToDLPGrant`, so
  the api layer can select the licence-backed price source on-prem.
- `cmd/dssone-server/main.go` — passes the loaded grant / licence-configured
  flag through `consoleOpts` (`LicenceGoverned`/`LicenceGrant`). The
  `-platform-admin-token` flag itself is unchanged.
- `docs/features/14-account-lifecycle.md`, `docs/PRODUCTION_CHECKLIST.md` —
  document the superadmin plane behind the same `-platform-admin-token`.

### New tests (cannot be run here)

- `internal/server/api/platform_test.go` — token guard (503 unconfigured, 401
  absent/wrong/tenant-session), catalogue CRUD, grant/revoke reflected in
  `GET /api/v1/account`, kill switch forcing a feature off, tenant create, and
  that every success lands on `platform_audit` with none in a tenant chain
  (`VerifyPlatformAuditChain` intact).
- `internal/server/store/platform_audit_test.go` — append + verify, append-only
  grants reject update/delete and insert for `dlp_app`.
- `internal/server/store/platform_test.go` — catalogue CRUD, kill switch
  set/clear, `TenantIDBySlug`, and the `MeterFeature` case proving `g1` ≠ `g12`.

## Phase-4 review notes addressed

- (a) trial-of-starter over-grant: fixed by forward migration 0075.
- (b) patcher group substring over-match: fixed in `MeterFeature`.

## Deferred to Phase 6

- `dssonectl` admin subcommands mirroring the platform routes — not done here;
  it expands scope to another binary with no local way to test. The HTTP surface
  is the deliverable.

## Risks a reviewer should check explicitly

- The forced-RLS test asserts `len(seen) == len(tenantScopedTables)`. If a build
  error or a mis-typed grant caused either new table to acquire a `tenant_id`,
  this would fail. Confirm `go test ./internal/server/store` is green.
- The `EffectiveFeatures` signature changed. All callers in-tree are tests (it
  is not yet wired into a live request path); confirm `go build ./...` finds no
  other caller.
- `pricesource.go`'s selector (`s.priceSource`) is defined for the on-prem
  wiring but is not yet consumed by a metering request path in this phase
  (review finding 4). Go does not flag an unused unexported method and there is
  no `golangci-lint` config in the repo, so `go build`/`go vet` are not expected
  to flag it; confirm on a host with the toolchain. It is an intentional seam
  for the deferred metering sweep (finding 2).
