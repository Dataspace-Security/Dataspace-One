# Implementation Plan — Stage 1: Edition-Split Hardening

Branch: `phase1-rename-unify` (HEAD cd7430b). No new branch/worktree. All work is
source edits; the host has no Go toolchain, so **no build/vet/test is run here** —
every "Verify" below is the command CI must run, not a claim that it passed. The
7-phase merge beneath this is itself UNVERIFIED; this stage is additive source work
CI verifies together with the merge.

## Design decisions (made here; no approved design doc covers the entitlement seam)

- **D1 — One entitlement-source seam in the `api` layer, mirroring the price seam.**
  `internal/server/api/pricesource.go` already selects the *price* source by edition
  (`s.priceSource`: licence grant on-prem, `feature_prices` in SaaS). Entitlements have
  **no** equivalent: four call sites read `db.TenantEntitlement(s)` directly, and on-prem
  that table is empty on a fresh install, so the signed `dslic2` grant's `PaidFeatures`
  are never honoured for *entitlement* — only for price. The fix is one resolver,
  `s.entitlementView(ctx, tenantID, product)`, that returns the `billing.EntitlementView`
  from the grant when `s.licenceGoverned` and from `db.TenantEntitlement` otherwise, plus
  a sibling `s.entitledProducts(ctx, tenantID)` for the "all products" callers. It lives
  in `api` (not `billing`) because `billing/resolution.go` is deliberately pure and must
  not import `store`/`license` — the same constraint `pricesource.go` respects. The
  `bundle` package gets its own thin adapter for the same reason (it already has its own
  `killSetFor`), fed the grant via a new `bundle.Service` option so it never imports `api`.

- **D2 — `licenceGoverned` must be gated on single-tenancy.** Today main.go sets
  `LicenceGoverned=true` whenever `licenseSvc.DLPGrant()` returns ok, which is **any**
  licensed deployment. A multi-tenant SaaS that loads a licence (e.g. for seat caps) would
  wrongly flip to licence-governed entitlement/prices for *every* tenant. Gate the wiring
  on `cfg.tenancy == "single"`, matching ARCHITECTURE.md §2 ("Entitlements: signed dslic2
  on-prem; live DB catalogue in SaaS").

- **D3 — Edition self-check is a pure function in a new `internal/server/edition` package.**
  It takes plain inputs (tenancy mode, licence-configured, patch-repo-configured) and
  returns the effective edition, entitlement source, and whether the patch role is enabled.
  No network, no DB — so one startup log line and one unit test assert the same wiring.

- **D4 — Installer-path reconciliation is docs/manifest-level only.** Exploration found the
  `deploy/airgap/` directory (compose.yml, .env.example, INSTALL.md) **does not exist** in
  this branch though README, the repo-layout block, and `deploy/deploy_test.go` all
  reference it: Phase 7's packaging work was reviewed-APPROVED but never landed here.
  Fully rebuilding Phase 7 packaging is out of Stage 1 scope (it is Stage 1's *exit*
  criterion to be proven by CI, and overlaps Phase V). Stage 1 **reconciles the
  references** so there is exactly one documented, self-consistent install path per edition
  and no dangling pointer: either the airgap manifest set is restored to satisfy the
  existing gate, or the references are corrected to the files that exist. Chosen approach:
  restore the minimal `deploy/airgap/` manifest set the gate and README already assume,
  because the gate (`deploy_test.go`) is committed and currently references files that are
  absent — leaving it is a guaranteed red build. SaaS path (enrollment token + `agent_url`
  one-liner/MSI, `internal/server/api/enrollment.go`) already exists and is sound; only its
  docs need to be the single stated SaaS path.

## Ordered items

- [ ] 1. Add the pure edition self-check package.
      Create `Edition` struct and `Resolve(tenancy string, licenceConfigured, patchRepoConfigured bool) Edition`
      returning effective edition (`saas`|`private`), entitlement source (`catalogue`|`licence`),
      and `PatchEnabled bool`. No imports beyond stdlib; no network/DB. Add a `String()`/`LogAttrs`
      helper for the startup line.
      Files: `internal/server/edition/edition.go`, `internal/server/edition/edition_test.go`
      Verify: `go test ./internal/server/edition/...` — new unit tests pass (table test over
      the four input combinations: multi+no-licence→saas/catalogue, single+licence→private/licence,
      single+no-licence is rejected at startup elsewhere so assert the function still classifies it
      private/catalogue, patch flag independent).

- [ ] 2. Emit the edition self-check as a startup log line in the server.
      In `run()` after `loadLicense`, call `edition.Resolve(cfg.tenancy, licenceConfigured,
      cfg.patchRepoDir != "" && sealer != nil)` where `licenceConfigured` is `licenseSvc != nil`,
      and log one structured line (`log.Info("edition", ...)`). Does not change behaviour; it makes
      the wiring observable and asserts item 1 is reachable from main.
      Files: `cmd/dssone-server/main.go`
      Verify: `go vet ./cmd/dssone-server/...` and `go build ./cmd/...` — compiles; grep of the log
      key is NOT the verification, the build is.

- [ ] 3. Gate licence governance on single-tenancy (D2).
      In `cmd/dssone-server/main.go`, change the `if grant, ok := licenseSvc.DLPGrant(); ok` block so
      it only sets `consoleOpts.LicenceGoverned/LicenceGrant` when `cfg.tenancy == "single"`. Update
      the adjacent comment. This is the one-line correctness fix that stops a licensed multi-tenant
      SaaS from flipping to licence-governed entitlements for every tenant.
      Files: `cmd/dssone-server/main.go`
      Verify: `go test ./cmd/dssone-server/...` (if present) and `go build ./cmd/...` — compiles.
      Depends on: nothing; do before item 5 so the resolver's SaaS/on-prem branch is driven by a
      correct `licenceGoverned`.

- [ ] 4. Add `grant.AllowedFeatureSet()` / entitlement helpers on `license.Grant`.
      Add a method on `license.Grant` (v2.go) returning its paid features as a `[]string` suitable
      for `billing.NewEntitlementView`, plus a `GrantFor(product)` lookup if a multi-product grant is
      present. Today only DLP is wired (`DLPGrant`); add `licensing.Service.GrantFor(product string)
      (license.Grant, bool)` returning the patcher grant too when the licence carries one, DLP via the
      existing `ToDLPGrant` path. Keeps the licence the single on-prem authority for BOTH products.
      Files: `internal/license/v2.go`, `internal/license/v2_test.go`,
      `internal/server/licensing/licensing.go`, `internal/server/licensing/licensing_test.go`
      Verify: `go test ./internal/license/... ./internal/server/licensing/...` — new tests pass.

- [ ] 5. Create the single entitlement-source resolver in the api layer (D1).
      Add `internal/server/api/entsource.go`: `func (s *Server) entitlementView(ctx, tenantID,
      product billing.Product) billing.EntitlementView` — on `s.licenceGoverned` build the view from
      the grant's paid features (via item 4's helper, patcher grant included), otherwise from
      `s.db.TenantEntitlement` (pgx.ErrNoRows → empty view, defaults still resolve). Add
      `func (s *Server) entitledProducts(ctx, tenantID) []billing.EntitlementView` for the "all
      products" callers (licence: the products the grant covers; SaaS: `db.TenantEntitlements`).
      Document that it is the twin of `priceSource`. Pure selection over data already loaded; no new
      store queries beyond the existing ones.
      Files: `internal/server/api/entsource.go`, `internal/server/api/entsource_test.go`
      Verify: `go test ./internal/server/api/... -run Entitlement` — new tests pass (SaaS reads DB,
      on-prem reads grant, unknown tenant → defaults-only view).
      Depends on: items 3 and 4.

- [ ] 6. Route the api-layer entitlement callers through the resolver.
      Replace direct `db.TenantEntitlement(s)` reads with `s.entitlementView`/`s.entitledProducts` in
      `usage.go` (`meteringLines`) and `account.go` (`tenantProducts`). Behaviour is unchanged in SaaS;
      on-prem these now reflect the grant instead of the empty table. Leave `platform.go`
      `entitlementOp`/`handlePlatformSetSeats` reading/writing the DB directly — they are already
      refused on-prem by `licenceRefusesWrite`, so they are SaaS-only writes and correctly stay on the
      DB. Add a comment at those write sites pointing to the resolver as the read authority.
      Files: `internal/server/api/usage.go`, `internal/server/api/account.go`,
      `internal/server/api/platform.go` (comment only)
      Verify: `go test ./internal/server/api/...` — existing usage/account/platform tests still pass;
      add one on-prem metering test asserting a grant-entitled paid feature is metered with an empty
      `tenant_entitlements` table.
      Depends on: item 5.

- [ ] 7. Route the bundle feature compilation through the same authority (Phase 6 seam).
      `bundle/features.go` reads `db.TenantEntitlement` directly, so an on-prem signed bundle carries
      only DB-derived (empty) entitlements, not the grant's. Add a `WithLicenceGrant`/`WithEntitlement
      Source` option on `bundle.Service` (set from main.go only when `cfg.tenancy == "single"`, mirroring
      item 3), and in `featuresFor` use the grant-derived allowed set when configured, else the DB read.
      The adapter lives in `bundle` (not `api`) so bundle never imports api — the same rule its existing
      `killSetFor` follows.
      Files: `internal/server/bundle/features.go`, `internal/server/bundle/service.go` (or wherever the
      Service/options live — confirm on open), `cmd/dssone-server/main.go`,
      `internal/server/bundle/bundle_test.go`
      Verify: `go test ./internal/server/bundle/...` — existing `TestPublishCarriesEffectiveFeatures`
      still passes; add a test that an on-prem bundle (grant-governed, empty DB entitlements) carries
      the grant's paid features.
      Depends on: items 3 and 4.

- [ ] 8. Tenancy-correctness audit fixes (ARCHITECTURE.md §2: degrade, never hard-fail on-prem).
      Audit every `cfg.tenancy`/`SingleTenant` branch and every worker gated by
      `billing.TenantAllows`. Confirmed-correct today: SIEM forwarder, ticketing sweep, retention cap,
      self-serve signup, SIEM reach — all already skip the plan/billing check under `single`. The one
      correctness gap is that on-prem entitlement now flows from the grant (items 5–7), so any remaining
      `billing.TenantAllows(...)`/`billing.Allows(plan,...)` call reached on-prem would consult the
      empty DB/plan rather than the grant. Make `billing.TenantAllows` honour the licence authority when
      on-prem by threading an optional entitlement lookup (or leave the two worker call sites unreachable
      on-prem, which they already are, and record that in a comment + test). No service may assume >1
      tenant or internet reach on-prem; add/confirm a test in the billing or api package pinning that an
      on-prem (licence-governed) feature check agrees with the grant.
      Files: `internal/server/billing/entitlements.go` (+ `entitlements_test.go`),
      `cmd/dssone-server/main.go` (comments only if no code change), any worker wiring found to assume
      multi-tenant
      Verify: `go test ./internal/server/billing/... ./internal/server/api/...` — tenancy tests pass;
      add a test asserting an on-prem feature gate does not read the empty DB as "unpaid".
      Depends on: item 5.

- [ ] 9. Reconcile installer paths to exactly one per edition (D4).
      Restore the minimal `deploy/airgap/` manifest set that README, the repo-layout block, and the
      committed `deploy/deploy_test.go` gate already assume: `deploy/airgap/compose.yml` (images pinned
      by digest, `pull_policy: never`, secrets as `_FILE`, migrate as its own service, bootstrap.sql under
      a subdir, metrics on loopback), `deploy/airgap/.env.example` (every substituted var documented), and
      `deploy/airgap/INSTALL.md` (the one on-prem procedure). Keep the SaaS path as the single documented
      SaaS install (enrollment token + `agent_url` one-liner/MSI from the cloud; `internal/server/api/
      enrollment.go` already returns `agent_url`). Ensure no `pm*` binary name appears anywhere under
      `deploy/`, `scripts/`, or `docs/` (ENTERPRISE_SAAS_PLAN.md's historical "pmserver deleted" note is
      allowed as history). Reconcile README prose so each edition names exactly one path.
      Files: `deploy/airgap/compose.yml`, `deploy/airgap/.env.example`, `deploy/airgap/INSTALL.md`,
      `README.md` (prose reconcile), `docs/ENTERPRISE_SAAS_PLAN.md` (Stage 1 exit note only if needed)
      Verify: `go test ./deploy/...` — the deploy gate reads `airgap/compose.yml` and
      `airgap/.env.example` and all invariants hold (flags/env exist in `cmd/dssone-server`, images
      digest-pinned, no-pull, loopback metrics, migrate role separation, no unused-service images).
      Depends on: none (independent of the resolver work); orderable last.

## Digest

The coder works from this Digest and opens a file only to edit it.

### `internal/server/api/pricesource.go` (read; pattern to mirror, not edited)
- `func (s *Server) priceSource(ctx context.Context) billing.PriceSource` — selects
  `licensePriceSource{grant: s.licenceGrant}` when `s.licenceGoverned`, else `newDBPriceSource`
  from `s.db.ListFeaturePrices`, degrading to `billing.CataloguePrices{}` on error.
- `func licenceCatalogue(grant license.Grant) []catalogueView` — synthesises the on-prem catalogue
  from the grant (defaults + `grant.PaidFeatures`). The entitlement resolver (item 5) is its twin
  for the *entitlement* side.
- Test: `internal/server/api/platform_test.go` sets `o.LicenceGoverned=true; o.LicenceGrant=grant`.

### `internal/server/api/server.go` (read; fields already present)
- `Server.licenceGoverned bool` and `Server.licenceGrant license.Grant` (lines ~117-126).
- `Options.LicenceGoverned bool` / `Options.LicenceGrant license.Grant`.
- Item 5's resolver reads these two fields. No struct change needed.

### `internal/server/billing/resolution.go` (read; pure, do NOT import store/license)
- `type EntitlementView struct{ Product Product; Allowed map[Feature]bool }`;
  `func NewEntitlementView(product Product, allowed []string) EntitlementView`.
- `func EffectiveFeatures(ent EntitlementView, assignments []Assignment, kills KillSet, deviceID, groupID string) map[Feature]bool`.
- `type PriceSource interface{ UnitPaise(product Product, feature Feature) int64 }`.
- Test: `internal/server/billing/resolution_test.go` (pure).

### `internal/server/billing/products.go` (read; catalogue authority)
- `func PaidFeatures(p Product) []Feature`, `func DefaultFeatures(p Product) []Feature`,
  `func FeatureProduct(f Feature) Product`, `func IsPaid(f Feature) bool`,
  `func PlaceholderPaise(f Feature) int64`. Products: `ProductDLP`, `ProductPatcher`.

### `internal/server/billing/entitlements.go` (item 8 — edit)
- `func TenantAllows(ctx, db *store.DB, tenantID uuid.UUID, f Feature) bool` (~line 130): resolves
  defaults + `db.TenantEntitlement`, fails OPEN on store error. Today reads the DB only. Item 8 makes
  it honour the licence authority on-prem (thread an optional lookup, or document+test that its two
  worker call sites are unreachable on-prem — confirm on open which is cleaner).
- Test: `internal/server/billing/entitlements_test.go` (add on-prem gate test).

### `internal/server/api/entsource.go` (item 5 — NEW)
- `func (s *Server) entitlementView(ctx context.Context, tenantID uuid.UUID, product billing.Product) billing.EntitlementView`
- `func (s *Server) entitledProducts(ctx context.Context, tenantID uuid.UUID) []billing.EntitlementView`
- On-prem path uses `s.licenceGrant` (+ item 4's `licensing.Service.GrantFor` for patcher); SaaS path
  uses `s.db.TenantEntitlement(s)`. Twin of `priceSource`.
- Test: `internal/server/api/entsource_test.go` (NEW).

### `internal/server/api/usage.go` (item 6 — edit)
- `func (s *Server) meteringLines(ctx context.Context, tenantID uuid.UUID) usageMetering` (~line 300):
  currently `ents, err := s.db.TenantEntitlements(ctx, tenantID)`; replace with `s.entitledProducts`.
  Everything after (counts via `s.db.MeterFeature`, `billing.MeteringLines`, kill-set withholding) is
  unchanged.
- Test: `internal/server/api/usage_test.go` if present; add on-prem metering case.

### `internal/server/api/account.go` (item 6 — edit)
- `func (s *Server) tenantProducts(ctx, tenantID, kills billing.KillSet, planFeatures map[billing.Feature]bool) map[string]map[string]bool`
  (~line 353): currently `ents, err := s.db.TenantEntitlements(ctx, tenantID)`; replace with
  `s.entitledProducts`. DLP plan-seed logic above it is unchanged.

### `internal/server/api/platform.go` (item 6 — comment only; read)
- `func (s *Server) licenceRefusesWrite(w, r) bool` and `entitlementOp`/`handlePlatformSetSeats`/
  `handlePlatformPutFeature` already 409 on-prem via `s.licenceGoverned` — SaaS-only writes, stay on DB.
- `func (s *Server) killSetFor(ctx) billing.KillSet` — fail-open kill-set adapter (request path).

### `internal/server/bundle/features.go` (item 7 — edit)
- `func (s *Service) featuresFor(ctx, tenantID, groupID *uuid.UUID) (map[string]map[string]bool, error)`
  reads `s.db.TenantEntitlement(ctx, tenantID, productKey)` per product; add grant-derived allowed set
  when a licence grant is configured on the Service.
- `func (s *Service) killSetFor(ctx) (billing.KillSet, error)` — adapter precedent (fails closed here).
- Needs a new Service option (`WithLicenceGrant`) set from main.go under `-tenancy single`.
- Test: `internal/server/bundle/bundle_test.go` — `TestPublishCarriesEffectiveFeatures` (line ~218)
  is the pattern; add an on-prem variant.

### `internal/license/v2.go` (item 4 — edit)
- `type Grant struct{ Product string; PaidFeatures []string; Seats int; Prices map[string]int64; NotBefore, ExpiresAt time.Time }`.
- `func (l License) ToDLPGrant() Grant` (~line 207) — DLP paid features `ai_prompt,edm,siem,ticketing,sso`.
- Add `func (g Grant) AllowedFeatures() []string` (returns `g.PaidFeatures`) and any multi-product
  lookup needed. Test: `internal/license/v2_test.go` (`TestToDLPGrant` at line ~139).

### `internal/server/licensing/licensing.go` (item 4 — edit)
- `func (s *Service) DLPGrant() (license.Grant, bool)` (~line 172): `nil` Service → false; else
  `s.lic.ToDLPGrant(), true`. Add `func (s *Service) GrantFor(product string) (license.Grant, bool)`
  returning the DLP grant for `"dlp"` and the patcher grant when the licence carries one.
- `func (s *Service) State(ctx) (State, error)`; `nil` Service → `State{Licensed:false}`.

### `cmd/dssone-server/main.go` (items 2, 3, 7 — edit)
- `func run(cfg config, log *slog.Logger) error` — add the `edition.Resolve(...)` log line after
  `loadLicense` (item 2).
- Block at ~line 577 `if grant, ok := licenseSvc.DLPGrant(); ok { consoleOpts.LicenceGoverned=true; ... }`
  — gate on `cfg.tenancy == "single"` (item 3) and pass the grant into the bundle service (item 7).
- `func loadLicense(ctx, db, cfg, deployment, log) (*licensing.Service, error)` (~line 903) —
  `-tenancy single` already requires a licence; unchanged.
- `type config struct{ role, tenancy, ... licensePath, patchRepoDir string }` — flags `-tenancy`
  (default `multi`), `-license`, `-patch-repo-dir`.

### `internal/server/edition/edition.go` + `_test.go` (item 1 — NEW)
- `type Edition struct{ Mode string; EntitlementSource string; PatchEnabled bool }`
- `func Resolve(tenancy string, licenceConfigured, patchRepoConfigured bool) Edition`.
- Pure; stdlib only. Test: table over the four combinations.

### `deploy/deploy_test.go` (item 9 — read; the gate)
- `var manifests = []string{"airgap/compose.yml", "docker-compose.yml"}`.
- Invariants: every flag/`DLP_*` env in a manifest exists in `cmd/dssone-server`; airgap images
  digest-pinned + `pull_policy: never`; secrets mounted as `_FILE` (`DLP_CA_KEK_FILE`); metrics port on
  `127.0.0.1`; migrate as its own service with `DLP_MIGRATE_DATABASE_URL`; bootstrap.sql under
  `/docker-entrypoint-initdb.d/lib/`; `TestEveryComposeVariableIsDocumented` reads `airgap/.env.example`;
  `TestNoManifestBundlesAServiceNothingUses` forbids minio/opensearch/nats/etc. images.
- `deploy/docker-compose.yml` exists (dev deps); `deploy/airgap/*` **does NOT exist** — item 9 creates it.

### `internal/server/api/enrollment.go` (item 9 — read; SaaS path authority, not edited)
- `createTokenResponse{ Token, AgentURL string, ... }` — `AgentURL: s.agentURL` returned beside the
  one-time token so the console renders a ready-to-run install command. This is the single SaaS path.

### What I verified
- Read: ENTERPRISE_SAAS_PLAN.md (Stage 1 + editions table), ARCHITECTURE.md §1–§3, pricesource.go,
  platform.go, usage.go, account.go (entitlement helper), billing/{products,resolution,entitlements}.go,
  bundle/features.go, store/entitlements.go, license/v2.go, licensing/licensing.go, api/server.go
  (struct/Options), api/enrollment.go, cmd/dssone-server/main.go (flags, wiring, loadLicense),
  deploy/deploy_test.go, deploy/docker-compose.yml, README.md.
- Confirmed the price seam exists and is live (usage metering); the **entitlement seam does not** —
  four direct `db.TenantEntitlement(s)` reads, none consulting the grant on-prem.
- Confirmed `licenceGoverned`/`licenceGrant` fields/options exist (server.go) and are wired from main.go,
  but NOT gated on tenancy (D2 gap) and DLP-only (D-item-4 gap).
- Confirmed `deploy/airgap/` is ABSENT though README/repo-layout/`deploy_test.go` reference it (D4 gap);
  no `pm*` binary survives in Dataspace-DLP outside the plan's history note.
- Build/vet/test NOT run — no Go toolchain on this host (per task constraint). CI must run every
  `go test ./...` / `go build ./...` / `go vet ./...` above together with the merge.
