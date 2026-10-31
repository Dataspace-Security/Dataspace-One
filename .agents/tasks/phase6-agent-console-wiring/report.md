# Phase 6 — Agent & Console Wiring — Final Report

Branch: `phase1-rename-unify` (no branch/worktree created; no merge to main; no push).

## Verification status — READ THIS FIRST

**This work was NOT BUILT, NOT VETTED, and NOT TESTED on this host.**

The host is a locked-down corporate Windows machine with **no Go toolchain, no
make, no Docker, and an unstable shell**. Per the environment constraint, nothing
in Phase 6 was compiled, vetted, or tested locally, and no `go mod tidy` was run.
All verification below is **source review only** (reads, greps, and git tree
inspection). **A clean diff is NOT a green build.** Every "pass" is a deferred
claim that a reviewer/CI with a real Go + PostgreSQL + Node environment MUST
confirm.

## Deferred CI commands a reviewer MUST run

Run from the repo root unless noted. None of these were run here.

```
go build ./...
go build -tags '' ./...     # confirm cmd/pmagent & cmd/pmctl are gone and nothing imports them
go vet ./...

go test ./internal/policy
go test ./internal/server/bundle
go test ./internal/agent/...
go test ./internal/server/billing
go test ./internal/server/api
go test ./internal/patch/...

# Store suite needs PostgreSQL (testcontainers or DLP_TEST_DATABASE_URL);
# includes the forced-RLS gate TestEveryTenantScopedTableForcesRLS.
go test ./internal/server/store

# Console (built/tested OFF-HOST only):
cd web/console && npm ci && npm test && npm run build
```

`go mod tidy` is expected to be a no-op unless a fold pulled a new dependency;
run it to confirm.

## What landed (source review only — UNVERIFIED by build/test)

Phase 6 is implemented across five incremental commits on `phase1-rename-unify`,
on top of the Phase 5 HEAD `bb42329`:

- `bfbda79` feat: carry per-group effective feature set in signed policy bundle (FEAT-001)
- `40cfc7d` feat: FEAT-002 agent-side feature gating + fold patch engine into dssone-agent
- `676b7f5` refactor: fold pmctl patch verbs into dssonectl, delete cmd/pmctl (FEAT-003)
- `47dbf65` docs: avoid literal go:build token in bundletool doc comment (FEAT-003)
- `746d287` feat: wire metering seams and gate console to purchased products (FEAT-004)

A final `Phase 6:` commit caps the phase with the task metadata and this report
(the per-FEAT commits were left in place as permitted; no force-push or
`reset --hard` was used).

### FEAT-001 — Bundle + protocol foundation
- `policy.Bundle` carries an optional `Features map[string]map[string]bool`
  (`json:"features,omitempty"`) inside the single JSON payload the Ed25519
  signature already covers. No second channel, no second signature. The policy
  package imports no billing.
- `bundle.Service.Publish` resolves the group-level effective set via
  `billing.EffectiveFeatures(..., "", groupID)` (deviceID empty — see limitation
  below) and threads it into the signed literal before marshal/sign.
- New protocol command kinds `Update` / `Uninstall` / `PatchStatus` with
  fixed-shape payload/result types in `internal/protocol/commands.go`.

### FEAT-002 — Agent gating + patch-engine fold + delete pmagent
- `policycache.Cache.FeatureOn(product, feature)` fails closed (nil/absent
  bundle or feature => false). Because the cache only stores bundles that passed
  `SignedBundle.Verify`, a `true` means effective-AND-verified.
- DLP paid add-ons (`discovery`, `ai_prompt`, `edm`) are gated at their call
  sites. The core DLP decision/enforcement path is never disabled by a
  missing/odd feature set (ADR-0004 fail-open), kept as a distinct code path.
- Patch install/uninstall over the command channel is fail-safe: it refuses and
  installs nothing absent signature+hash+approval+entitlement.
- `cmd/pmagent` is deleted (`git rm`); the `dssone_patch_legacy` tag is removed
  from the folded install-engine files.

### FEAT-003 — Fold pmctl into dssonectl + delete pmctl
- `keygen` / `build` / `inspect` / `send` are folded under a `dssonectl patch`
  verb (`cmd/dssonectl/patch.go`) over the untagged `internal/patch/bundletool`.
- `cmd/pmctl` is deleted (`git rm`), including testdata and the acquisition-only
  verbs that had no home in the isolated monorepo.

### FEAT-004 — Metering/enforcement seams + console gating + Patcher pillar
- The metering path gains the first live `billing.MeteringLines` caller that
  consumes the `PriceSource` and `KillSet` seams, so a killed feature produces
  no invoice line (removes the unused-seam vet risk).
- Phase-4 carry-overs confirmed present in-tree (verify-only, no change):
  migration `0075_fix_trial_of_starter.sql` and `store.MeterFeature`'s
  whole-token patcher match.
- The React console exposes held products + per-product effective features and
  gates nav/routes off that data; adds the Patcher pillar pages gated by
  `requires:{product:'patcher'}`.

## Source-review confirmations performed on this host

- `cmd/pmagent` and `cmd/pmctl` are absent from HEAD's tree; no `.go` file in the
  Dataspace-DLP repo imports them (the only remaining mentions are doc comments
  in `cmd/dssonectl/patch.go` describing the fold; other matches live in the
  separate `Dss-Offline-Patcher` repo, out of scope).
- `cmd/dssonectl/patch.go` and the folded `internal/agent/patch/**` tree are
  present in HEAD.
- The review verdict (`verdict.json`) is APPROVED over commits `bfbda79..746d287`.

## Recorded limitations / follow-ups (not defects for this phase)

- The embedded feature set is **group-level** (deviceID empty), to preserve the
  per-group signed-bundle storage/serve model. Device-scope assignment overrides
  are deferred beyond Phase 6.
- Patch `update`/`uninstall` over the command channel is fail-safe-**refuse**
  only until a later phase threads a signed-manifest reference, content hash and
  trust material; the end-to-end install path is not exercisable yet.
- `internal/patch/e2e` remains behind `//go:build dssone_patch_legacy` and was
  already broken under that tag before Phase 6; it does not affect the default
  build and is flagged for later cleanup.
- The `exec:<HSM>` signer round-trip test was not re-homed (needs a built
  fakehsm helper that cannot run here); the code is folded verbatim and the
  file-key signer path is tested. A CI reviewer with Go can re-add it.

## Bottom line

Phase 6 is committed on `phase1-rename-unify` and the task is marked completed.
The implementation is **UNVERIFIED on this host**: NOT BUILT, NOT VETTED, NOT
TESTED. A reviewer/CI must run the deferred commands above before treating it as
green. A clean diff is not a green build.
