# Implementation Plan: Stage 4 patch distribution + two-phase install

All work is UNVERIFIED: this host has no Go toolchain, make or Docker, and the shell is unstable. Details per FEAT live in `features/FEAT-00N.json`; shared context in `context.json`. Stacked on `phase1-rename-unify` (HEAD 619b68d). No branch, no worktree, no push.

## Decisions (grounded in code read)

- **Gaps found that the brief did not name.** `internal/server/patch` has no HTTP routes, nothing calls `IngestBundle`, nothing inserts `patch_endpoints`, nothing dispatches `patch_targets`, and `Service.repo` is never used. So Stage 4 must also add: an agent sync endpoint (registers the endpoint, reports state), a dispatcher, the console REST surface and a live bundle-upload intake path. Done inside the FEATs below.
- **Repo reuses `objstore.Store`.** `internal/patch/repo` is rewritten over it, per-tenant keys `tenants/<uuid>/patch/<aa>/<sha>` through `TenantStore`. On-prem with only `-patch-repo-dir` gets an fs objstore rooted there. No second abstraction.
- **Download.** S3 backend: single-object presigned GET (TTL default 10m, max 1h), issued only after checking the device's target, deployment active and package approved. fs backend: mTLS `GET /api/agent/v1/patch/content/...`. Mode flag `-patch-download-mode auto|presigned|stream`; `presigned` never silently streams. Agent verifies SHA-256 against the signed ticket.
- **Trust.** Server signs a per-device `PatchTicket` (sha, size, embedded approved `manifest.Package`, approvals, delivery policy, expiry) with the existing deployment `patch_signing_key`. Public key(s) are pinned at enrollment via a new `EnrollResponse.PatchSigningKeys`, separate from the policy key. Entitlement = `FeatureOn("patcher", windows|multi_os)`. Old agents must re-enroll (renewal does not re-pin).
- **State machine.** Migration 0079 adds columns only (no new table, so forced RLS is inherited). Forward-only transitions enforced in Go (`allowedTransition`); defer rules enforced both in the agent and on the server.
- **Delivery policy is per deployment** (existing deadline/window/reboot_policy/ignore_windows plus `admin_only`, `bandwidth_kbps`, `defer_step_minutes`, `policy_rev`). Tenant-wide defaults deferred.
- **End-user UI.** Windows: `WTSSendMessageW` Yes/No dialog from the service (no user-session helper). macOS/Linux: documented stub.
- **Staging is hash-checked, not encrypted**, in a SYSTEM/Admin-only directory.
- **Intake.** Untag only `acquire/authenticode` (and `msi` if pure); the missing `roots.pem` embed is removed in favour of system roots plus an optional PEM file. Rest of the acquisition zone stays tagged.

## Ordered items

- [ ] 1. FEAT-001: repo over objstore, download authorization, agent download routes, flags `-patch-download-mode` / `-patch-presign-ttl`, Stage 3 notes 1-3.
      Files: `internal/objstore/{objstore,config,fs}.go`, `cmd/dssone-server/{objstore,main}.go`, `internal/patch/repo/repo.go` (+test), `internal/server/patch/{patch,states,download}.go`, `internal/server/agentapi/{server,patch}.go`, docs.
      Verify (CI): `go build ./... && go test ./internal/objstore/... ./internal/patch/repo/... ./internal/server/patch/... ./internal/server/agentapi/... ./deploy/...`.
- [ ] 2. FEAT-002 (needs 1): ticket types, `IssueTicket`, patch keys at enrollment, agent `VerifyTicket`, CommandEngine refusal replaced by verify-first.
      Files: `internal/protocol/{patch,commands,event}.go`, `internal/server/patch/signing.go`, `internal/server/enrollment/service.go`, `internal/server/agentapi/handlers.go`, `internal/agent/{config/config.go,client/client.go,agent.go,commands.go}`, `internal/agent/patch/{ticket,command}.go`, `cmd/dssone-agent/main.go`.
      Verify (CI): `go test ./internal/protocol/... ./internal/agent/... ./internal/server/patch/... ./internal/server/enrollment/...`.
- [ ] 3. FEAT-003 (needs 1, 2): migration 0079, Sync, dispatcher, admin install trigger (RBAC + audit), console REST, agent sync route.
      Files: `internal/server/store/migrations/0079_patch_two_phase.sql`, `internal/server/patch/{model,deployments,twophase,dispatch,trigger,sweep}.go`, `internal/server/api/{patch,server}.go`, `internal/server/agentapi/patch.go`, `cmd/dssone-server/main.go`.
      Verify (CI): `go test ./internal/server/patch/... ./internal/server/store/... ./internal/server/api/... ./internal/server/agentapi/...` (Postgres 16; includes `TestEveryTenantScopedTableForcesRLS`).
- [ ] 4. FEAT-004 (needs 1-3): agent stager, downloader, Manager/decide, verified install, install_staged command, sync client, Windows prompt + stub.
      Files: `internal/agent/patch/{stage,download,twophase,prompt,prompt_windows,prompt_other,command}.go`, `internal/agent/patch/patchtypes/patchtypes.go` (InWindow), `internal/agent/client/patch.go`, `internal/agent/{agent,commands}.go`.
      Verify (CI): `go vet ./... && GOOS=windows go vet ./... && go test ./internal/agent/...`.
- [ ] 5. FEAT-005 (needs 1): vendor-signature check at intake, upload API, `dssonectl patch send --via api`.
      Files: `internal/patch/acquire/authenticode/*.go` (untag, drop embed), maybe `internal/patch/msi/*`, `internal/server/patch/{vendorsig,intakefile,intake}.go`, `internal/server/api/patch.go`, `cmd/dssonectl/patch.go`, `internal/patch/bundletool/send.go`, `cmd/dssone-server/main.go`.
      Verify (CI): `go build ./... && go test ./internal/patch/acquire/authenticode/... ./internal/server/patch/...`.
- [ ] 6. FEAT-006 (needs 3, 5): console pages and api.ts, ADR-0015, docs, `report.md` (UNVERIFIED, exact CI commands, Stage 3 note disposition, deferred list).
      Files: `web/console/src/lib/api.ts`, `web/console/src/pages/patch/*.tsx`, `docs/adr/0015-*.md`, `docs/{ENTERPRISE_SAAS_PLAN,ARCHITECTURE,AGENT_PROTOCOL,DATA_MODEL}.md`, `deploy/airgap/INSTALL.md`, `.agents/tasks/stage4-patch-distribution/report.md`.
      Verify (CI): `cd web/console && npm ci && npm test && npm run build`; `go test ./deploy/...`.
- [ ] 7. Convergence loop (fixer + semantic reviewer, max 2 iterations, gate `review.json`) and finalize with capstone commit whose message starts `Stage 4:`.

## Digest

Verified by reading (no build or test could be run): `go.mod` module `github.com/dataspace-security/dssone`; latest migration `0078`; HEAD 619b68d.

| File | Block to change | Covering test | Notes |
|---|---|---|---|
| `internal/patch/repo/repo.go` | `type Repo struct{Dir}`, `New`, `Path`, `Publish` (fs only) | new `repo_test.go` | legacy tagged code calls `repo.New(dir)`; keep it |
| `internal/server/patch/patch.go` | `Service{repo *repo.Repo}`, `Options`, `New` | `patch_test.go` | `s.repo` currently unused |
| `internal/server/patch/signing.go` | `SignManifest`, `SigningPublicKey` | new `ticket_test.go` | key is singleton in `patch_signing_key` (0068) |
| `internal/server/patch/deployments.go` | `depCols`, `scanDeployment`, `queryTargets`, `NewDeployment.validate`, `CreateDeployment` insert, `evaluate`, `DeploymentAction` advance busy check | `patch_test.go` | states in use today: pending, downloading, downloaded, installing, installed, verified, failed, pending_reboot, lost_after_install, not_applicable, exception |
| `internal/server/patch/model.go` | `NewDeployment`, `Deployment`, `Target` | `patch_test.go` | |
| `internal/server/patch/catalog.go` | `SetPackageState(publish func)`, `PurgePackage` | `patch_test.go` | publish callback has no caller yet |
| `internal/server/patch/intake.go` | `IngestBundle` (nobody calls it) | `patch_test.go` | |
| `internal/server/store/migrations/0079_patch_two_phase.sql` | new | store suite | `patch_targets` and `patch_deployments` already ENABLE+FORCE RLS in 0067 |
| `internal/server/agentapi/server.go` | `routes()` table | agentapi tests | all non-anonymous routes get `requireDevice` automatically |
| `internal/server/api/server.go` | route registration; `Options.Patch` exists, no routes | api tests | guards `adminOr403`, audit `auditOn` |
| `internal/protocol/commands.go` | `UpdatePayload`, kinds | protocol/agent tests | |
| `internal/protocol/event.go` | `EnrollResponse` (has `SigningPublicKey`) | enrollment/client tests | |
| `internal/server/enrollment/service.go` | `Result`, `enroll`, `signingPublicKey` | enrollment tests | best-effort key fetch pattern |
| `internal/agent/config/config.go`, `client/client.go` | `Identity.BundleSigningKey`, enroll + renew copy (~L255, L271) | client tests | |
| `internal/agent/patch/command.go` | `CommandEngine`, `InstallOne`, `UninstallOne` (refuse today) | new tests | |
| `internal/agent/commands.go` | `answerCommand` switch, `answerUpdate` | `commands_test.go` | |
| `internal/agent/agent.go` | `patch` field, `NewCommandEngine` call (~L235), `start()` helper | `agent_test.go` | `FeatureOn` already used at L207, L288 |
| `internal/patch/acquire/authenticode/*.go` | `//go:build dssone_patch_legacy`, `//go:embed roots.pem` (file absent) | `authenticode_test.go` | |
| `cmd/dssone-server/main.go` | flags block (~L257-285), `patchEnabled` (~L424), patch switch (~L649), agentapi/enrollment wiring | `deploy/deploy_test.go` | every new flag/env declared, read, documented |
| `web/console/src/pages/patch/*.tsx`, `lib/api.ts` | placeholders | vitest helpers | no console endpoints existed |

Not verified: anything compiles, any test passes, migration 0079 applies on a populated DB, `WTSSendMessageW` signature and constants, `x/sys` helpers, SigV4 presign vectors from Stage 3.
