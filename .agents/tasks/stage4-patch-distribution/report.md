# Stage 4 report: patch distribution and two-phase install

## UNVERIFIED

No build, vet, gofmt, test, migration or npm command was run for any part of Stage 4. The
authoring host has no Go toolchain, `make`, Docker or Node, and its shell is unreliable.
Everything below was written and checked by reading only. Nothing has run against a real
Postgres, an S3 endpoint or a Windows host. Treat every claim of "built" as "written".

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

- Fixed: 1 inline-credential error text; 2 objstore doc on the lake layout; 3 fs empty
  directory pruning.
- Open: 4 cursor `..` returns 500; 5 default compose `objects` volume ownership; 6 retention
  check and drop run in separate transactions; 7 compile and runtime unverified.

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
