# Stage 4 report: patch distribution and two-phase install

## UNVERIFIED

No build, vet, gofmt, test, migration or npm command was run for any part of Stage 4. The
authoring host has no Go toolchain, `make`, Docker or Node, and its shell is unreliable.
Everything below was written and checked by reading only. Nothing has run against a real
Postgres, an S3 endpoint or a Windows host. Treat every claim of "built" as "written".

Stages 1, 2 and 3 are in the same state. They were also never compiled or tested (no Go
toolchain), so everything beneath Stage 4 on this branch (`phase1-rename-unify`) is
unverified too. Nothing here is evidence that the branch builds. CI is the only gate.

## Final review verdict

Source: `review.json` in this folder (details in `review.md`, range `619b68d..HEAD`, 6
commits, 114 files). Verdict: **APPROVED**, with these findings:

1. The presigned URL is a bearer capability for its TTL (default 10m, capped at 1h). Device
   binding exists only in the audited grant. Confirmed, non-blocking. Document in ADR-0015.
2. The whole stage is unverified (no go build/vet/test/gofmt, no vitest). CI must gate the
   merge. Confirmed.
3. Pinned patch keys are delivered at enrollment only. No re-pin or rotation path. Likely.
4. `internal/objstore/config.go` error text now names only the `_FILE` env var although the
   inline variables still work, and `config_test.go` expects the variable name without the
   suffix. Confirmed, minor, unrelated wording regression. NOT fixed in this step.
5. MSI, MSU and ZIP vendor signatures are only reported as `unverified`, and MSIX is checked
   structurally only. The console should surface that status. Confirmed.

"APPROVED" was reached by reading the diff. It does not mean the code was run.

## What was built, per feature

- **FEAT-001, repository and download.** Patch content moved onto `objstore.Store` with
  per-tenant keys (`tenants/<tenant>/patch/<aa>/<sha>`), re-hashed on publish. Download
  authorization with presigned or mTLS-stream grants (`DLP_PATCH_DOWNLOAD_MODE`,
  `DLP_PATCH_PRESIGN_TTL`). Target-state constants and the `allowedTransition` table.
  Stage 3 notes 1 to 3 fixed.
- **FEAT-002, tickets.** Server-signed, device-bound `PatchTicket` signed with
  `patch_signing_key`, public keys pinned at enrollment, `VerifyTicket` on the agent
  (signature, device, expiry, hash binding, approvals, entitlement). Install is impossible
  without it.
- **FEAT-003, server state machine.** Migration 0079, `Sync`, dispatcher with advisory lock,
  admin install trigger, console REST, `POST /api/agent/v1/patch/sync`, server-enforced
  defer rules.
- **FEAT-004, agent.** Staging store, resumable throttled downloader, pure `decide()`,
  `Manager`, Windows `WTSSendMessageW` prompt and a non-Windows stub, `install_staged`
  command.
- **FEAT-005, intake.** Vendor-signature verification at intake, `POST
  /api/v1/patch/bundles`, trusted keys (migration 0080), quarantine objects,
  `dssonectl patch send -via api`, new flags `DLP_PATCH_MAX_BUNDLE_BYTES`,
  `DLP_PATCH_QUARANTINE_DIR`, `DLP_PATCH_VENDOR_ROOTS_FILE`,
  `DLP_PATCH_REQUIRE_VENDOR_SIGNATURE`.
- **FEAT-006, console and docs (this step).** `lib/api.ts` types and calls for the patch REST
  surface (field names copied from the Go json tags in `internal/server/patch/model.go`);
  `lib/patch.ts` pure helpers with `lib/patch.test.ts`; the four Patches pages
  (`Needed`, `Catalog`, `Approve`, `Deploy`) now read live data. The install-now action is
  rendered only for owner/admin (same `session.role` check as `Rollout.tsx`) and the API
  enforces it again. ADR-0015, plan, architecture, data model docs.

## Design decisions and deviations

- Ticket key is the patch key, not the policy key. Delivery policy is per deployment.
- An install that users may defer now requires a deadline (behaviour change to
  `CreateDeployment`). Rollback forces `admin_only`.
- A rejected bundle row's `bundle_id` is stored as `rejected:<row uuid>` (unique constraint).
- Patch plane enable condition is now `(patch-repo-dir or object store) and sealer`. The
  production and airgap manifests set an object store by default, so they enable the patch
  plane when a sealer exists, and the `patch-repo` volume is unused. Review this.
- Console: `PatchPageProps` moved to `pages/patch/shared.tsx` and gained `session`;
  `Needed.tsx` re-exports it. `App.tsx` now passes `session` to the four patch routes.
  `lib/nav.ts` is unchanged.
- Console: the deployment detail is an inline card under the table, not a drawer. Rings are
  entered as text, one per line (`name: group, group`). Pause, resume and cancel have API
  calls in `api.ts` but no buttons yet.
- `/patch/needed` is an honest empty list (`implemented: false`); the page says the report
  does not exist, not that the fleet is patched.

## Stage 3 review notes

- Fixed (by reading only): 1 inline-credential error text; 2 objstore doc on the lake
  layout; 3 fs empty directory pruning. Caveat: the final review (finding 4) says the error
  text in `internal/objstore/config.go` still names only the `_FILE` variable and that
  `config_test.go` disagrees, so treat note 1 as NOT reliably fixed and re-check it.
- Open: 4 cursor `..` returns 500; 5 default compose `objects` volume ownership; 6 retention
  check and drop run in separate transactions; 7 compile and runtime unverified.

## Files touched

Per `review.md`: `internal/patch/repo`, `internal/objstore`, `internal/server/patch`,
`internal/server/api` and `agentapi`, migrations 0079 and 0080, `internal/server/enrollment`,
`internal/agent` (patch, client, agent.go, commands.go, patchtrust.go), `internal/protocol`,
`internal/patch/acquire` (authenticode, msi), `bundletool`, `manifest`, `cmd/*`,
`web/console`, `docs/*`, `deploy/airgap/INSTALL.md` and this task folder. Exact list:
`git diff --stat 619b68d..HEAD`.

## Open items

- Stage 3 notes 4 to 7 (above) and the note 1 caveat.
- Review findings 1 to 5. Findings 3 (key rotation) and 5 (console prominence of
  `unverified`) need product decisions and were not addressed.
- Everything under "Still deferred".
- The `patch-repo` volume is unused in the production and airgap manifests. Review.

## Still deferred

Tenant-level delivery defaults table; server-side deadline fallback trigger; macOS and Linux
user prompt and tray UI; encrypted staging; CRL/OCSP revocation for vendor certificates; the
tagged remainder of the acquisition zone; an API to edit a deployment's delivery policy
(so `policy_rev` never rises); post-install health checks on the agent; metered-connection
detection; pre-Stage-4 agents must re-enroll to pin patch keys; SigV4 presign vectors
unverified (Stage 3 code reused); MSIX only structurally checked, MSI and other formats
`unverified`; console buttons for pause/resume/cancel and key management; console upload UI;
needed-patches report.

## Likely CI fix spots

- `go.mod` / `go.sum` after untagging `authenticode` and `msi` (`go mod tidy`).
- `gofmt` alignment of hand-written struct literals and tables.
- `internal/patch/repo` and every caller of the old `Publish`/`Path` API; build-tagged
  legacy code under `dssone_patch_legacy` no longer compiles with the new repo API.
- Windows-only files: `prompt_windows.go` syscall usage, `GOOS=windows go vet`.
- The `InTenant` closures that fill outer variables (assume the closure may re-run).
- `deploy/deploy_test.go` flag/env/compose invariants for the new flags.
- Console: `tsc --noEmit` under `strict`, `noUncheckedIndexedAccess`, `noUnusedLocals`,
  `verbatimModuleSyntax`; the JSX in `Deploy.tsx` (`fieldset` nesting) and Prettier output.
- Postgres tests: migrations 0079 and 0080, `TestEveryTenantScopedTableForcesRLS` (0080
  adds `patch_trusted_keys` to the isolation list).

## Exact CI commands

```
go mod tidy                      # expect no diff
go build ./...
go vet ./...
GOOS=windows go vet ./...
GOOS=darwin go vet ./...
make test
go test ./deploy/...
go test ./internal/server/store/...      # needs Postgres 16
go test ./internal/objstore/... ./internal/patch/... ./internal/protocol/... ./internal/agent/... ./internal/server/... ./cmd/...
docker compose -f deploy/airgap/compose.yml config --quiet
cd web/console && npm ci && npm test && npm run build
```

## Local checks for FEAT-006

Read-back TypeScript pass only (imports, prop types, unused names, strict-mode index
access): NOT RUN under `tsc`. `npm test`, `npm run build` and `go test ./deploy/...`: NOT RUN.
No compose manifest was changed in this step.
