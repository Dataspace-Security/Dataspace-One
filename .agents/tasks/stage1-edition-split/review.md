# Stage 1 (edition split) review — APPROVED

See the timestamped review document `2026-11-05-182518-review.md` in this directory for the full semantic review. Summary below.

## Verdict: APPROVED

Stage 1 adds one edition-aware entitlement authority so the SaaS and private editions resolve entitlements the same way they already resolve prices, and fixes two real wiring bugs. Reviewed as source only (no Go toolchain on this host); the three FEAT findings are corroborated by reading the diff of commits `16b3715` and `fdd267e` against base `cd7430b`.

## What was verified by inspection

- **FEAT-001** — `internal/server/edition` is pure (stdlib only), `Resolve` classifies the three combinations correctly, and `LogArgs` is wired into a startup log line. `Grant.AllowedFeatures` is nil-safe and `ToDLPGrant` is unchanged. `licensing.GrantFor` returns the DLP grant for `"dlp"`, false otherwise, and is nil-safe. `main.go` now gates `LicenceGoverned`/`LicenceGrant` on `cfg.tenancy == "single"` — the licensed-multi-tenant bug is fixed.
- **FEAT-002** — `api/entsource.go` is a faithful twin of `pricesource.go`; `entitlementView`/`entitledProducts`/`grantFor` are coherent and keep `billing` import-pure. `usage.go` and `account.go` route through `entitledProducts`; the only remaining direct `db.TenantEntitlement(s)` reads are the resolver's own SaaS branch, the two SaaS-only platform.go handlers, and bundle/features.go's own SaaS branch — matching the acceptance criteria. The bundle grant reaches the signed bundle via `WithLicenceGrant`. The tenancy audit holds: both `TenantAllows` callers in `main.go` are gated under `cfg.tenancy != "single"`, so the function is unreachable on-prem; the entitlements.go change is comment-only.
- **FEAT-003** — the `deploy/airgap` files were already tracked on this branch; the step was a correctly-recorded no-op. No `pm*` binary names survive outside the allowed history note.

## Non-blocking items (not code defects)

1. Nothing was compiled or tested; CI must run the full build/vet/test and the deploy gate against the 7-phase merge.
2. `deploy/airgap/compose.yml` ships a placeholder `@sha256:0000…` digest to be pinned at release.
3. The DB-backed tests need `DLP_TEST_DATABASE_URL` to run in CI.
4. `TenantAllows` is on-prem-safe only because of its two call-site gates; a future caller added without the gate would reintroduce the empty-DB-as-unpaid bug. Documented and test-pinned.

None of these block Stage 1. The source is internally consistent, the signatures line up, the two correctness bugs are fixed, and the scope constraints (ADR-0013, billing purity, no store/license import in the pure packages) are honoured.
