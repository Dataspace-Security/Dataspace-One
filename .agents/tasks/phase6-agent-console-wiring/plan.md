# Phase 6 — Agent & Console Wiring — Implementation Plan

Branch `phase1-rename-unify` (do NOT branch/worktree). End with ONE commit whose
message starts `Phase 6:`. **Environment: locked-down Windows host — NO Go
toolchain, NO make, NO Docker, unstable shell. Nothing here is built, vetted, or
tested locally; a clean diff is NOT a green build and no "pass" may be claimed.**
All verification is a source-review checklist plus the exact deferred CI command.

This plan is also authored as FEAT artifacts in `features/FEAT-00{1..4}.json`
with `task.json` / `context.json` in this directory; the items below are ordered
by dependency and each leaves the tree compiling in principle.

## Design decisions (recorded, grounded in the code read)

- **Feature set rides the existing signed bundle, group-scoped.** Bundles are
  compiled and signed PER GROUP (`internal/server/bundle/service.go` `Publish`
  takes `groupID`) and served to every device in the group
  (`internal/server/agentapi/policy.go` serves `LatestForRing` by group). A new
  optional `Features` map is added to `internal/policy.Bundle`, filled from
  `billing.EffectiveFeatures` and carried inside the one JSON payload the
  Ed25519 signature already covers — **no second channel, no second signature**.
  `billing.EffectiveFeatures` is per-device (device-over-group), but embedding a
  per-device set would force one signed bundle per device and break the
  per-group storage/serve model. So Phase 6 embeds the **group-level** set
  (`deviceID` passed empty). Device-scope assignment overrides are an explicit,
  recorded limitation deferred beyond Phase 6; the brief's gating targets
  (`ai_prompt`, `edm`, `discovery`; `staged_rollout`, `multi_os`, `auto_approve`)
  are tenant/group-level in practice.
- **Fail-open vs fail-safe stay distinct.** Gating only withholds PAID add-ons;
  the core DLP decision/enforcement path is never disabled by a missing/odd
  feature set (ADR-0004 fail-open). The patch install path verifies
  signature+hash+approval+entitlement and installs nothing on any failure
  (fail-safe). These remain separate code paths.
- **`policycache.FeatureOn` is the single gate.** The cache only ever stores a
  bundle that passed `SignedBundle.Verify` (both `load()` and `Install()` verify
  first), so a `true` from `FeatureOn` already means "effective AND signature
  verified"; `nil` bundle => `false`.
- **Untag only what goes active.** The `dssone_patch_legacy` tag is broad
  (internal/agent/patch/**, internal/patch/**, cmd/pm*). Remove it ONLY from the
  install-engine files folded into the agent (FEAT-002) and the four pmctl verbs
  folded into dssonectl (FEAT-003), plus the specific support packages those
  paths need. Acquisition-only code that has no home is deleted with pmctl, not
  left as dead tagged code.

---

- [ ] 1. **Bundle + protocol foundation.** Add an optional `Features map[string]map[string]bool` (`json:"features,omitempty"`, product→feature→on) to `policy.Bundle`, keeping the policy package free of any billing import. In `bundle.Service.Publish`, resolve the group's effective set for `ProductDLP` and `ProductPatcher` via `billing.EffectiveFeatures(view, assignments, kills, "", groupID)` (reading entitlements/assignments from the store and the kill set via a small store→`billing.KillSet` adapter that keeps `api` out of `bundle`), and thread the result into the `policy.Bundle` literal inside `insertSigned`'s `InsertBundleFunc` so it is part of the one `json.Marshal` that feeds `signer.Sign`. Add `CommandKindUpdate`/`CommandKindUninstall`/`CommandKindPatchStatus` constants plus their fixed-shape payload/result types to `internal/protocol/commands.go` (not yet wired into dispatch).
      Files: `internal/policy/model.go`, `internal/server/bundle/service.go`, `internal/server/bundle/bundle_test.go`, `internal/protocol/commands.go`, (+ a store→KillSet adapter: `internal/server/bundle/*.go`)
      Verify: SOURCE REVIEW — policy imports no billing; `Features` is set before the single marshal that is signed; three constants + types exist. DEFERRED CI: `go build ./...`; `go test ./internal/policy ./internal/server/bundle`. (Cannot run here.)

- [ ] 2. **Agent gating + patch-engine fold + delete pmagent.** Add `policycache.Cache.FeatureOn(product, feature string) bool` (false on nil bundle) and gate the agent-visible DLP paid capabilities at their call sites — `discovery` (scanner start), `ai_prompt` (browser assistant path), `edm` (decision index matching) — using it, WITHOUT ever gating off the core decision/enforcement path (fail-open). Remove the `dssone_patch_legacy` tag from the install-engine files in `internal/agent/patch/**` now active and the specific `internal/patch/{pki,trust,store,...}` support files the install+verify path needs (record the exact list). Handle `update`/`uninstall`/`patch_status` in `internal/agent/commands.go` through the folded engine, verifying signature+hash+approval+entitlement before installing (fail-safe). Construct/start the engine in `internal/agent/agent.go`. `git rm` all of `cmd/pmagent`.
      Files: `internal/agent/policycache/cache.go` (+ `cache_test.go`), `internal/agent/agent.go` (+ `agent_test.go`), `internal/agent/commands.go` (+ `commands_test.go`), `internal/agent/decision/*.go`, `internal/agent/browser/*.go`, `internal/agent/patch/*.go` (untag), `internal/patch/{pki,trust,...}/*.go` (untag as needed), `cmd/dssone-agent/main.go`, DELETE `cmd/pmagent/*`
      Verify: SOURCE REVIEW — no `cmd/pmagent` importers; gating never disables core DLP; install path installs nothing on any verification failure; `git rm` is a real deletion. DEFERRED CI: `go build ./...`; `go vet ./...`; `go test ./internal/agent/...`. (Cannot run here.) Depends on item 1.

- [ ] 3. **Fold pmctl into dssonectl + delete pmctl.** Add `keygen`, `build` (.pmb), `inspect`, `send` as dssonectl subcommands (parent `patch` verb) in `cmd/dssonectl/main.go`, calling untagged `internal/patch` helpers (manifest build/verify, pki/signer keygen, transfer send) in the existing `runScan`-style flag-set pattern; update `usage()`. Untag only the moved-verb code + its remaining required support files (disjoint from item 2's untag list). Keep the sign/verify/build round-trip test coverage under its new home. `git rm` all of `cmd/pmctl` (including testdata and the acquisition-only verbs not folded: auto/intel/fetch/requests/library/retention/netpolicy/policy/trust/msrc/catalog).
      Files: `cmd/dssonectl/main.go` (+ a new `patch.go` run-function file + test), `internal/patch/{manifest,pki,signer-equivalent,transfer}/*.go` (untag as needed), DELETE `cmd/pmctl/*`
      Verify: SOURCE REVIEW — no `cmd/pmctl` importers; four verbs dispatch to untagged helpers; no importer-less leftover package. DEFERRED CI: `go build ./...`; `go vet ./...`; `go test ./internal/patch/...` + the new dssonectl test. (Cannot run here.) Coordinate untag scope with item 2.

- [ ] 4. **Metering/enforcement seams + console gating + Patcher pillar.** Give `billing.MeteringLines` its first live caller on a metering/enforcement path that consumes `s.priceSource` (PriceSource) and `s.killSetFor` (KillSet) so a killed feature produces no invoice line and reads off end to end (removes the unused-seam vet risk). Verify (do not redo) migration `0075_fix_trial_of_starter.sql` and `store.MeterFeature`'s whole-token patcher match are present/correct. Expose which products a tenant holds + per-product effective features (extend `accountResponse` or add `GET /api/v1/entitlements`; mirror in `api.ts`). Gate console nav/routes off that entitlement data (`nav.ts` `requires` predicate + `App.tsx`/`Sidebar` context) so unpurchased products / unentitled features hide, and add the Patcher pillar pages (Needed/Catalog/Approve/Deploy) in a `patches` nav group gated by `requires:{product:'patcher'}`.
      Files: `internal/server/api/*.go` (metering handler/worker, `account.go`), `internal/server/api/pricesource.go` (confirm caller), `internal/server/store/entitlements.go` + `migrations/0075_*.sql` (verify only), `web/console/src/lib/api.ts`, `web/console/src/lib/nav.ts` (+ `nav.test.ts`), `web/console/src/App.tsx`, `web/console/src/components/Sidebar.tsx`, `web/console/src/pages/patch/*.tsx` (new)
      Verify: SOURCE REVIEW — metering handler passes both seams into `MeteringLines`; `s.priceSource` has a real caller; 0075 + `MeterFeature` present; nav gating + Patcher routes gated. DEFERRED CI: `go build ./...`; `go vet ./...`; `go test ./internal/server/billing ./internal/server/api`; `go test ./internal/server/store` (PostgreSQL; forced-RLS gate stays green); `cd web/console && npm ci && npm test && npm run build`. (Cannot run here.)

- [ ] 5. **Single Phase 6 commit.** Stage the touched files by name (never `git add -A`/`.`; use `git rm` for the deleted `cmd/pmagent` and `cmd/pmctl` trees) and commit on `phase1-rename-unify` with a message starting `Phase 6:`. Do NOT merge to main.
      Files: (git index only)
      Verify: `git status` shows the intended files staged and the pm* trees removed; `git log -1 --oneline` shows the `Phase 6:` subject on `phase1-rename-unify`. (`dir`/`git` read-only checks only; no build.)

---

## Digest

The coder edits from this; open a file only to change it.

### `internal/policy/model.go`
- Block: `type Bundle struct { ... }` (around line 279). Add, after `Labels`:
  `Features map[string]map[string]bool `json:"features,omitempty"`` with a
  sibling-style doc comment (carried inside the signed payload; omitempty so
  existing fixtures/signatures are unaffected). No new import.
- Test: `internal/server/bundle/bundle_test.go` (verifies a compiled bundle
  round-trips through `SignedBundle.Verify`). Verified today: cannot build here.

### `internal/policy/bundle.go`
- Block: `func (sb SignedBundle) Verify(...)` — UNCHANGED. It verifies over
  `sb.Payload` (the exact marshalled `Bundle` bytes), so a new inner field is
  covered by the existing signature automatically. Read-only reference.

### `internal/server/bundle/service.go`
- Block: `func (s *Service) Publish(...)` — after `EnsureSigningKey`/
  `LoadSigningKey` and before `insertSigned`, resolve entitlements + group
  assignments + kill set and build the two `map[billing.Feature]bool` via
  `billing.EffectiveFeatures(view, assignments, kills, "", groupStr)`.
- Block: `func (s *Service) insertSigned(...)` → the `policy.Bundle{...}` literal
  inside `InsertBundleFunc` — add `Features: features` so it is in the single
  `json.Marshal(b)` that feeds `signer.Sign(payload)`. Signing/versioning
  unchanged.
- New: a small store→`billing.KillSet` adapter (calls `store.ListKillSwitches`
  + `billing.NewKillSet`) living in the bundle package so `api` is not imported.
- Test: `internal/server/bundle/bundle_test.go`.

### `internal/protocol/commands.go`
- Block: after `CommandKindLabel` — add `CommandKindUpdate`,
  `CommandKindUninstall`, `CommandKindPatchStatus` constants + `UpdatePayload`,
  `UninstallPayload`, `PatchStatusResult` types (fixed-shape, doc-commented like
  `QueryPayload`/`LabelPayload`). Field names match the folded engine +
  `internal/patch/manifest`.
- Test: `internal/agent/commands_test.go` (agent-side dispatch added in item 2).

### `internal/agent/policycache/cache.go`
- Block: add `func (c *Cache) FeatureOn(product, feature string) bool` reading
  `c.current.Load()` (nil → false) then `b.Features[product][feature]`. Doc: a
  `true` means effective-and-verified because only verified bundles are stored.
- Test: `internal/agent/policycache/cache_test.go` — nil bundle → all false; set
  Features → matching bool.

### `internal/agent/agent.go`
- Block: `func New(opt Options)` — construct the patch install engine (state dir
  under `opt.Config.DataDir`); add a field to `Agent`.
- Block: `func (a *Agent) Run(ctx)` — the `start("discovery", ...)` guard gains
  `&& a.cache.FeatureOn("dlp","discovery")`; add `start("patch", ...)` if the
  engine is loop-driven. The `ai_prompt`/`edm` gates live at their subpackage
  call sites (browser Options flag, decision index-match guard).
- Test: `internal/agent/agent_test.go`, plus decision/browser tests.

### `internal/agent/commands.go`
- Block: `func (a *Agent) answerCommand(...)` switch — add `case
  protocol.CommandKindUpdate/Uninstall/PatchStatus` → new `a.answerUpdate`/
  `answerUninstall`/`answerPatchStatus` (mirror `a.answerLabel`), each calling
  the folded engine with fail-safe verification (sig+hash+approval+entitlement).
- Test: `internal/agent/commands_test.go`.

### `internal/agent/patch/**` + `internal/patch/**`
- Block: remove the leading `//go:build dssone_patch_legacy` line from the
  install-engine files (item 2) and the four-verb + required support files
  (item 3). Record the exact per-file list in each FEAT's `findings`; keep
  acquisition-only files tagged or delete with pmctl. No single existing test
  pins this today (they are all behind the tag); the deferred `go build ./...`
  with no tags is the real check.

### `cmd/dssone-agent/main.go`
- Block: `runAgent` / `main` switch — ensure the folded engine is reachable;
  add a patch state-dir/config flag only if the engine needs one. Keep one
  `dlp-agent run`.

### `cmd/dssonectl/main.go` (+ new `cmd/dssonectl/patch.go`)
- Block: `main()` switch on `os.Args[1]` — add `case "patch":` dispatching
  keygen/build/inspect/send sub-verbs via `flag.NewFlagSet` (the `runScan`
  pattern). Update `usage()`. Logic calls untagged `internal/patch` helpers.
- Test: new `cmd/dssonectl/*_test.go` for the sign/verify/build round-trip
  (moved from `cmd/pmctl/bundles_test.go`/`signer_test.go`).

### DELETE `cmd/pmagent/*` (item 2) and `cmd/pmctl/*` incl. `testdata/` (item 3)
- `git rm` the named files. Both are `package main`, so no in-repo importer; the
  deferred `go build ./...` confirms nothing dangling.

### `internal/server/api/*.go` (metering) + `account.go` + `pricesource.go`
- Block: the usage/metering handler or maintenance sweep gains the first live
  `billing.MeteringLines(s.priceSource, view, counts)` call with
  `s.killSetFor(ctx)` applied so a killed feature is withheld. This also gives
  `s.priceSource` a real caller (removes the vet-risk seam).
- Block: `accountResponse` / `handleGetAccount` (around the `Features` map) —
  add the per-product products/features the console needs (or a new
  `GET /api/v1/entitlements`), built from entitlements via
  `billing.EffectiveFeatures` with the kill set.
- Verify-only: `internal/server/store/entitlements.go` `MeterFeature` whole-token
  match; `migrations/0075_fix_trial_of_starter.sql`.
- Test: `internal/server/billing/*_test.go`, `internal/server/api/*_test.go`,
  `internal/server/store/isolation_test.go` (forced-RLS gate — no new
  tenant-scoped table expected).

### `web/console/src/lib/nav.ts` + `App.tsx` + `Sidebar.tsx` + `lib/api.ts` + `pages/patch/*.tsx`
- Block: `NavItem`/`NavGroup` gain `requires?: {product:string; feature?:string}`;
  `showsItem`/a new predicate consults a `NavContext` carrying the entitlement
  map; add a `patches` group (Needed/Catalog/Approve/Deploy) gated by
  `requires:{product:'patcher'}`. `App.tsx` registers the four routes and passes
  the entitlement context; `api.ts` mirrors the server entitlement shape; new
  pages follow the `{session, onUnauthenticated}` + `ui.tsx` table pattern.
- Test: `web/console/src/lib/nav.test.ts` — patcher item hidden without Patcher;
  DLP paid item hidden without its feature. Console is built/tested OFF-HOST.

### What was verified
- Build command: `go build ./...` — **NOT run** (no Go toolchain on this host).
- Vet: `go vet ./...` — **NOT run**.
- Go tests: `go test ./internal/policy ./internal/server/bundle ./internal/agent/... ./internal/server/billing ./internal/server/api ./internal/patch/...` and `go test ./internal/server/store` (needs PostgreSQL; includes `TestEveryTenantScopedTableForcesRLS`) — **NOT run**.
- Console: `cd web/console && npm ci && npm test && npm run build` — **NOT run**.
- `go mod tidy` — **NOT run** (expected no-op unless a fold pulls a new dep).
- What a source review confirmed stands today (pre-change baseline): the signed-bundle lifecycle (`bundle/service.go` sign-what-you-store → `policy.SignedBundle.Verify` → `policycache` verify-on-load/install), that licensing gates nothing on the agent today (so bundle-carried gating is new), that `billing.EffectiveFeatures`/`KillSet`/`PriceSource` are pure and that `s.priceSource`/`s.killSetFor` are wired only into `handleGetAccount` (the deferred seams), and that `cmd/pmagent` and `cmd/pmctl` are fully `dssone_patch_legacy`-tagged `package main` with no in-repo importers. **A clean diff is NOT a green build; every "pass" is deferred to CI.**
