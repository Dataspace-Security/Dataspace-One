# Superadmin plane: catalogue, entitlements, lifecycle, kill switch, platform audit

Phase 5 turns the thin `-platform-admin-token` seam into a full superadmin plane: eleven routes under `/api/v1/platform/…` that control the feature/price catalogue (CRUD over `feature_prices`), entitlement grant/revoke and seat ceilings (writes `tenant_entitlements`), tenant creation, a global feature/product kill switch, and a reader over a new deployment-wide, hash-chained platform audit log. Writes are live in SaaS and refused (409) on a licence-governed on-prem deployment, where the signed dslic2 grant is the authority; catalogue reads on-prem are synthesised from the grant. This review covers the two Phase 5 commits (`86dd2d3` plus the fix pass `bb42329`) against the Phase 4 base `33ec9f4`, and it is the second pass: the prior review's one blocking finding (a stale `EffectiveFeatures` caller) is re-checked below.

Watch for: the blocking build break from v1 is **fixed** (confirmed — all six `EffectiveFeatures` callers now pass a `KillSet`). The kill switch and price source are wired only into the `GET /api/v1/account` view, not into a metering or enforcement request path (confirmed — intended, deferred to the Phase 6 metering sweep, which has no live caller in-tree yet). On-prem catalogue reads now come from the grant, not an empty DB table (confirmed fixed). No new tenant-scoped tables; the two new tables are deployment-wide with no `tenant_id`/RLS. No local build or test run is possible on this host, so every judgement below is from reading the diff against the named Phase 4 patterns.

**Verdict**: APPROVED

## High-level view

Every superadmin route is registered with `s.mux.HandleFunc` (never `s.authenticated`) and each handler calls `s.platformAuthorized(w, r)` as its first statement. `platformAuthorized` itself is byte-for-byte unchanged: 503 when no token is configured, a per-source throttle, then `subtle.ConstantTimeCompare` against the `X-Platform-Token` header. A tenant console bearer or session can never reach these handlers, and the API test asserts exactly that (tenant bearer → 401).

Cross-tenant superadmin acts are recorded on a new deployment-wide `platform_audit` table with its own single global hash chain, modelled on `audit.go`'s length-prefixed hashing. The affected tenant, when there is one, is a nullable `target_tenant` column, never the chain key — so a platform act is never spliced into a tenant's own hash-chained `audit_log`. The test confirms a grant lands on `platform_audit` and writes zero rows to the tenant chain.

Both new tables (`platform_audit` 0073, `feature_kill_switches` 0074) are deployment-wide: no `tenant_id`, no RLS, system-role writes, app-role reads — the same shape as `deployment_key`/`patch_signing_key`/`feature_prices`. Neither is added to `tenantScopedTables`, so `TestEveryTenantScopedTableForcesRLS` (which asserts `len(seen) == len(tenantScopedTables)` over a `pg_class` scan filtered to tables carrying a `tenant_id`) stays green by construction.

The price source matches Phase 4's `PriceSource` seam: on-prem (`licenceGoverned`) reads `license.Grant.Prices` and synthesises the catalogue from the grant; SaaS reads `feature_prices`. The selector is wired from `main.go` through `licensing.DLPGrant()`. `resolution.go` stays free of store/license imports — the kill set and price source are passed in as plain data.

The diff folds in the two Phase 4 review notes: a forward data migration `0075` narrows the trial-of-starter over-grant, and `MeterFeature`'s patcher branch switches from a bare substring match to a space-padded whole-token match so `g1` no longer matches inside `g12`.

<details>
<summary>Issues (3)</summary>

1. **Kill switch / price source not on the metering or enforcement path** — `killSetFor` and `priceSource` are consumed only by `handleGetAccount`; the metering sweep and per-endpoint enforcement do not yet take a `KillSet` or use `priceSource`. A killed feature reads off in the account view but is not yet stopped at metering/enforcement. Confirmed intended: those are pre-positioned seams for the Phase 6 metering sweep, which has no live caller in-tree. No action for Phase 5; the Phase 6 sweep must adopt both.
2. **`priceSource` not yet consumed by a request path** — `s.priceSource` is defined but called by no metering path this phase. Go does not flag an unused unexported method and the repo has no `golangci-lint` config, so `go build`/`go vet` should not fail on it; confirm on a host with the toolchain. Intentional seam.
3. **`EffectiveFeatures` has no live production caller** — all in-tree callers are tests. The signature change is therefore safe in-tree but means the kill switch's resolver-level override (killing a default, killing a whole product) is exercised only by unit tests, not by a running request. Confirm off-host that `go build ./...` finds no other caller. Tied to issue 1.

</details>

<details>
<summary>Details</summary>

### Auth seam: every platform route behind `platformAuthorized`, unchanged

The eleven routes are registered in `server.go` `routes()` with `s.mux.HandleFunc`, not `s.authenticated`, so no principal is established and no `InTenant` scoping runs — a superadmin act names its target tenant explicitly (by slug in the body or path) rather than acting *as* a tenant. Each handler's first statement is `if !s.platformAuthorized(w, r) { return }`.

`platformAuthorized` (account.go) is not touched by this diff — the account.go change is confined to `handleGetAccount`. It still answers 503 when `platformAdminToken == ""`, throttles per client IP via `RecordLoginAttempt` before comparing, and uses `subtle.ConstantTimeCompare` against the `X-Platform-Token` header. `TestPlatformPlaneNeedsTheToken` drives all four refusal paths, including a tenant admin's own bearer (`token-a`) → 401 — the "never reachable via a tenant role or session" guarantee the brief demands.

### Platform audit: a separate global chain, tenant recorded as a column

`platform_audit` (0073) is a single deployment-wide hash chain. `AppendPlatformAudit` runs under `InSystem`, takes `pg_advisory_xact_lock` over a constant key (not a tenant id), reads the chain head, computes `row_hash` with `platformAuditRowHash` — a length-prefixed hash over the predecessor's `row_hash` and the row's fields, reusing `canonicalJSON`/`genesisHash` from `audit.go` — and inserts. `VerifyPlatformAuditChain` recomputes from genesis. The length-prefixing matters for the same reason the per-tenant chain prefixes: `"delete"+"policy-1"` cannot collide with `"deletepolicy"+"-1"`.

The separation-of-duty property the brief asks about holds: `auditPlatformAct` passes the affected tenant as `TargetTenant` (a nullable column), and the account-style tenant-chain entry that `platformOp` writes is untouched. So a suspend still shows "suspended by Dataspace" in the owner's own log *and* gains a platform-log row; a catalogue edit or kill switch (which name no tenant) goes only to `platform_audit`. `TestPlatformEntitlementGrantReflectsInAccount` asserts `countPlatformAudit("platform.entitlement.grant") == 1` and `countAudit(...) == 0` — a platform act does not leak into tenant A's hash chain.

`auditPlatformAct` logs and swallows an audit-write error rather than failing the act, matching `auditAsPlatform`'s existing fail-open choice: losing the evidence row does not undo a decision that already took effect. A superadmin act that mutates state can therefore leave no platform-audit row on a transient DB error — the same trade-off the base already makes for the tenant chain.

### Deployment-wide tables stay out of the RLS gate

`platform_audit` (0073) and `feature_kill_switches` (0074) both declare no `tenant_id` and no RLS, with system-role writes and app-role reads — `platform_audit` append-only (`select, insert` to `dlp_system`, `select` to `dlp_app`), `feature_kill_switches` lifting-allowed (`select, insert, update, delete`). This is the `0020`/`0068`/`0069` pattern. `isolation_test.go` is comment-only. The forced-RLS test scans `pg_class` for tables named `tenants`/etc. or carrying a `tenant_id` column, so neither new table enters `seen` and the `len(seen) == len(tenantScopedTables)` assertion stays balanced — `TestEveryTenantScopedTableForcesRLS` is satisfied by construction. The one failure mode to watch: if a future edit gave either table a `tenant_id`, the assertion would fail (the table would appear in `seen` without being in the slice), which is the intended tripwire.

### On-prem authority is the signed grant, SaaS is the live catalogue

`pricesource.go` supplies the two concrete `PriceSource` halves Phase 4 left open: `dbPriceSource` over `feature_prices` (SaaS) and `licensePriceSource` over `license.Grant.Prices` (on-prem), both falling back to the compiled-in placeholder so metering never prices at zero by accident. `s.priceSource` selects by `licenceGoverned`. `licenceGoverned`/`licenceGrant` are set in `New` from `Options`, and `main.go` sets them when `licenseSvc.DLPGrant()` reports a grant — a typed-nil `*Service` returns `false`, so an unlicensed SaaS deployment keeps the DB path.

The v1 finding that on-prem catalogue *reads* still hit the DB is fixed: `handlePlatformListFeatures` branches on `licenceGoverned` and, on-prem, returns `licenceCatalogue(s.licenceGrant)` with `"source":"licence"` — the product's free defaults plus the grant's paid features, each priced from the grant or the placeholder, consistent with `licensePriceSource`. `TestPlatformCatalogueOnPremReadsFromLicence` proves the granted paid features (`siem`, `edm`) appear even though a fresh `feature_prices` would be empty, and that a write still returns 409. Entitlement and seat writes are refused on-prem by `licenceRefusesWrite`; the kill switch is deliberately allowed on-prem as an operational override, documented in the handler and 0074's header.

### Kill switch reflected in the account view only

`EffectiveFeatures` gains a `KillSet` parameter threaded as the final override: a killed feature resolves off even when entitled and assigned, and the `'*'` sentinel takes a whole product's defaults down. `KillSet` is plain data (`NewKillSet`/`Killed`), so `resolution.go` keeps its no-store/no-license purity. `handleGetAccount` loads the set once per request (`killSetFor`, which fails open — a store error kills nothing, the right direction for an override that would otherwise take the deployment down) and ANDs it into the DLP features map, so a tenant sees the platform act in its own `GET /api/v1/account`.

The reach stops there. The metering sweep (`billing.MeteringLines`) and per-endpoint enforcement take neither the `KillSet` nor `s.priceSource`; `MeteringLine`/`MeteringLines` have no non-test caller anywhere in-tree. So in this phase a kill switch forces a feature off in the account view but does not yet stop metering or enforcement, and `EffectiveFeatures`' resolver-level kill (including killing a default or a whole product) is exercised only by `TestEffectiveFeaturesKillSwitchOverrides`, not by a live path. The report defers this to the Phase 6 metering sweep along with the sweep itself. This is a documented, intended gap, not a regression — but the Phase 6 sweep must thread both seams or the kill switch and on-prem pricing will remain cosmetic on the billing path.

### Fix-pass resolution of the v1 blocker

The v1 blocking finding was a stale `EffectiveFeatures(ent, nil, dev, grp)` call in `TestEffectiveFeaturesDefaultsAlwaysOnNeverMetered` against the new 5-arg signature, which would fail `go build`/`go test ./internal/server/billing`. Confirmed fixed: a repo-wide grep shows one production definition and ten test call sites, and every call site — including that test (now `EffectiveFeatures(ent, nil, KillSet{}, dev, grp)`) — passes a `KillSet` in the third position. No other caller exists, so the signature change is contained.

### Phase 4 notes folded in

`0075_fix_trial_of_starter.sql` is a forward data migration (0072 already ran; history is not rewritten) that empties the `allowed_features` of DLP entitlements for tenants on `plan='trial'` with `pending_plan='starter'`, matching `billing.Allows('starter', …) == false` for the five gated features. It is guarded by `allowed_features <> array[]::text[]`, so re-running is a no-op. `MeterFeature`'s patcher branch replaces `position(a.target_id in e.groups) > 0` with `position(' ' || a.target_id || ' ' in ' ' || e.groups || ' ') > 0`, a space-padded whole-token match over the space-joined `groups`, so `g1` no longer matches inside `g12`; the DLP branch is untouched.

### Store surface and schema cross-checks

`platform.go` adds catalogue CRUD over `feature_prices` (`UpsertFeaturePrice` upserts on `(product, feature)` and writes `updated_at` — confirmed present in 0069), kill-switch set/clear/list, and `TenantIDBySlug` (queries `slug` and `deleted_at`, both present in 0001_core). Entitlement grant/revoke and seats reuse the existing `TenantEntitlement`/`SetTenantEntitlement`; `CreateTenant(ctx, slug, name, edition)` matches tenants.go. The handler validates that a granted feature is a real paid feature of the named product (`FeatureProduct(f) == Product(product) && IsPaid(f)`), so granting a default (`core`) or an unknown feature is a 400, and the feature strings (`siem`, `edm`, `core`) map correctly through the `products.go` catalogue.

### Commit, branch, and merge posture

Two commits make up Phase 5: `86dd2d3` "Phase 5: superadmin plane …" and the fix pass `bb42329` "Phase 5: fix review findings …". Both subjects start `Phase 5:`. HEAD is on `phase1-rename-unify` and `git branch --contains HEAD` lists only that branch — no merge to main. The brief anticipated a single commit; a second `Phase 5:` fix commit on the same branch is a reasonable response to the v1 review and does not violate the "no merge to main" or branch constraints. Worth noting the two-commit shape to whoever expected exactly one.

</details>

<details>
<summary>File map</summary>

New:
- `internal/server/store/migrations/0073_platform_audit.sql` — deployment-wide, hash-chained, append-only platform audit table (no `tenant_id`/RLS).
- `internal/server/store/migrations/0074_feature_kill_switches.sql` — deployment-wide kill switch keyed on `(product, feature)`, `'*'` sentinel for whole product.
- `internal/server/store/migrations/0075_fix_trial_of_starter.sql` — forward data migration narrowing the trial-of-starter over-grant.
- `internal/server/store/platform_audit.go` — `AppendPlatformAudit` (global advisory lock), `ListPlatformAudit`, `VerifyPlatformAuditChain`.
- `internal/server/store/platform.go` — catalogue CRUD, kill-switch methods, `TenantIDBySlug`.
- `internal/server/api/platform.go` — the eleven superadmin handlers, `auditPlatformAct`, `licenceRefusesWrite`, `killSetFor`.
- `internal/server/api/pricesource.go` — `dbPriceSource`/`licensePriceSource`, `priceSource` selector, `licenceCatalogue`.
- `internal/server/api/platform_test.go`, `internal/server/store/platform_test.go`, `internal/server/store/platform_audit_test.go` — plane, store, and chain tests.

Changed:
- `internal/server/api/server.go` — registers the `/api/v1/platform/…` routes (HandleFunc); adds `licenceGoverned`/`licenceGrant` fields and `Options`.
- `internal/server/api/account.go` — `handleGetAccount` ANDs the kill set into the DLP features map; `platformAuthorized` unchanged.
- `internal/server/billing/resolution.go` — adds `KillSet` and threads it through `EffectiveFeatures`.
- `internal/server/billing/resolution_test.go` — all callers updated for the new signature; adds the kill-switch test.
- `internal/server/store/entitlements.go` — `MeterFeature` patcher branch whole-token match.
- `internal/server/store/isolation_test.go` — comment only.
- `internal/server/licensing/licensing.go` — `(*Service).DLPGrant()`.
- `cmd/dssone-server/main.go` — passes grant/flag through `consoleOpts`.
- `docs/features/14-account-lifecycle.md`, `docs/PRODUCTION_CHECKLIST.md` — document the plane.

Full diff: `git -C <repo> diff 33ec9f4 HEAD` (Phase 4 base → HEAD `bb42329`).

</details>
