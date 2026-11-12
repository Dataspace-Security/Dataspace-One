# Implementation Plan: Stage 5 enterprise table-stakes

Branch `phase1-rename-unify` (HEAD 9c5fbe5). No new branch or worktree. Nothing can be compiled, signed or run on this host; every item is UNVERIFIED and every "Verify" below is a CI/lab command, not something the coder can run. The full step lists live in `features/FEAT-00N.json`; `context.json` holds the shared conventions. This file is the ordered summary plus decisions and the Digest.

## Decisions (one or two sentences each)

- Linux enforcement is fanotify in user mode, not a kernel module: it needs only CAP_SYS_ADMIN, no signing, and reuses `verdict.Server` (budget, in-flight cap, counters). It gates opens of existing files on removable and network mounts; it cannot judge a write to USB because fanotify gives no open flags or destination and the file is empty at open.
- Fail-open is absolute for the 5 s watchdog, panics, decider errors, overload, own-pid and unresolved paths. Per-policy fail-closed (`policy.Action.FailClosed`) denies ONLY when the 2 s decision budget expires for an applicable blocking policy while enforcement is applied; "slow" is the one condition a fail-closed customer asked us to treat as deny.
- `ShimAttached` for fanotify comes from a new `Server.RegisterShim()` that is called only after a live, marked fanotify group exists and released on exit, so the heartbeat `ShimHealthy`, the rollout gate and the `enforcement_capable` probe stay truthful.
- Windows and macOS are scaffolding only (`deploy/shims/**`: README, shared C header, build and signing checklists, banner on every file, no kernel source). The user-mode halves exist (Windows pipe already; new macOS Unix-socket listener with root-peer check). A Go test pins the C header to `protocol.go`.
- RBAC is deny-by-default with a permission catalogue; built-in role sets are derived from today's guards (legacy-equivalence test); tenant custom roles are ADDITIVE so they can never silently remove an existing guard.
- Two-person change approvals default to `direct` (no behaviour change) and are opt-in per tenant per action. The kill-switch panic path is never gated on enable; entitlement change by the superadmin plane (single shared token, no user identity) cannot be two-person and is recorded as a limitation.
- Break-glass is a new feature with distinct names (`break_glass_grants`, `Principal.ElevationGrantID`) because `Principal.BreakGlass` already means the SSO-recovery session. Expiry is enforced in SQL on every read; the sweeper only audits and alerts. The elevated set excludes RBAC, approval-settings and break-glass administration.
- Key rotation: a context-prefixed signed document, verified by a currently pinned key, strictly `seq == last+1`, delivered on patch-sync, persisted before use. It cannot recover from theft of the current private key (re-enrollment does); stated in the runbook.
- Presigned grants stay bearer capabilities (S3 cannot bind device or single-use); tighten with 5 m default / 15 m cap, a per-target grant ceiling, client IP in the audited grant, and bucket-policy guidance.
- Public status page lives at `/public/status` (not `/status`, which the console SPA may own) and public probe notes become count-free so deployment-wide scale is not published.

## Ordered items

- [ ] 1. FEAT-001 Linux fanotify enforcement + per-policy fail-closed.
      Files: internal/policy/{model,failclosed}.go, internal/agent/decision/loop.go, internal/agent/verdict/{protocol,server,fanotify_core,fanotify_linux,fanotify_other}.go (+tests), internal/agent/{agent,shim}.go, internal/server/api/policies.go, docs/ENFORCEMENT_LINUX.md, ADR-0004 table.
      Verify (CI): `go test ./internal/policy/... ./internal/agent/...` and `GOOS=linux|windows|darwin go vet ./internal/agent/...`; tests prove 5 s allow, panic/overload/own-pid allow, fail-closed only on budget expiry, ShimAttached lifecycle.

- [ ] 2. FEAT-002 Windows/macOS scaffolding + macOS user-mode listener (needs item 1 for reason code 5).
      Files: deploy/shims/** (banner, header, READMEs, BUILD, SIGNING_CHECKLIST), internal/agent/verdict/{listener_darwin,listener_other,header_test}.go, docs/ENFORCEMENT_SHIMS.md, docs/adr/0016-enforcement-shim-scope.md.
      Verify (CI): `go test ./internal/agent/verdict/...`, `GOOS=darwin go vet ./internal/agent/...`.

- [ ] 3. FEAT-003 SCIM Groups + deprovision hardening + RBAC (migrations 0081, 0082).
      Files: internal/server/rbac/*, store/{rbac,scimgroups}.go, store/migrations/0081,0082, store/isolation_test.go, api/{scim,authz,rbac,server,patch,policies,rollout,retention,billing,bundles,...}.go, tenancy/tenancy.go, docs.
      Verify (CI): `go test ./internal/server/rbac/... ./internal/server/store/... ./internal/server/api/...`; legacy-equivalence and deny-by-default tables.

- [ ] 4. FEAT-004 Change approvals + break-glass (migrations 0083, 0084; needs item 3).
      Files: internal/server/{changeapproval,breakglass}/*, store/{changeapprovals,breakglass}.go, migrations, isolation_test.go, api/{changeapprovals,breakglass,retention,rollout,billing}.go, webhooks/webhooks.go, cmd/dssone-server/main.go (sweeper worker), docs/runbooks/break-glass.md.
      Verify (CI): `go test ./internal/server/changeapproval/... ./internal/server/breakglass/... ./internal/server/api/... ./internal/server/webhooks/...`.

- [ ] 5. FEAT-005 Resilience: preflight extras, status page, PITR/multi-AZ, restore drill (independent).
      Files: internal/server/preflight/*, cmd/dssone-server/main.go (runPreflight), internal/server/{status,api}/status*.go, deploy/production/{README,POSTGRES_HA}.md, docs/runbooks/{disaster-recovery,restore-drill}.md, scripts/restore-drill.sh, .github/workflows/ci.yml, deploy/runbook_test.go.
      Verify (CI): `go test ./internal/server/preflight/... ./internal/server/status/... ./internal/server/api/... ./deploy/...` and the `restore-drill` job.

- [ ] 6. FEAT-006 Stage 4 findings: key rotation, presign tightening, objstore wording (migrations 0085, 0086; independent).
      Files: internal/protocol/{patchkeyrotation,patchsync,event}.go, internal/agent/{patch/keyrotation,patch/twophase,patch/ticket,patchtrust,client/client,config/config,agent}.go, internal/server/patch/{keyrotation,download,patch,twophase}.go, enrollment/service.go, agentapi/handlers.go, cmd/dssone-server/{main,patchdist}.go, internal/objstore/config.go, docs.
      Verify (CI): `go test -race ./internal/agent/patch/...` plus `go test ./internal/protocol/... ./internal/server/patch/... ./internal/server/enrollment/... ./internal/objstore/... ./cmd/... ./deploy/...`.

- [ ] 7. FEAT-007 Validation plan, never-executed smoke scripts, docs, and report.md (after items 1-6).
      Files: docs/validation/**, docs/ENTERPRISE_SAAS_PLAN.md, docs/FEATURES.md, `.agents/tasks/stage5-enterprise/report.md`.
      Verify (CI): `bash -n` on every new .sh, `Invoke-ScriptAnalyzer` on every .ps1, `go test ./deploy/...`.

- [ ] 8. Convergence loop (max 2 iterations): fixer runs cross-FEAT integration read-back (migration numbers 0081-0086 unique, isolation_test.go list, webhooks list, Principal fields, build tags) then fixes review findings; reviewer writes `.agents/tasks/stage5-enterprise/review.json`.

- [ ] 9. Finalize: capstone commit whose message starts `Stage 5:` with named files only; no push, no merge.

## Digest

Verified by reading: nothing was built or run (no Go, make, Docker). Build and test commands come from `context.json` and the Stage 4 context; they are CI-only.

| File / block | Signature and lines read | Covering test |
|---|---|---|
| internal/agent/verdict/server.go | `Options{Decider,Log,Budget,Now}`, `New`, `ShimAttached() = active>0` (L144), `Serve`, `serveConn`, `decide` (budget expiry `<-ctx.Done()` returns Allow/ReasonTimeout), `observationOf` (unexported) | server_test.go (`TestShimAttachedReportsReality`, start/ask helpers) |
| internal/agent/verdict/protocol.go | `Magic 0x44535652`, `Version 1`, `MaxFrameBytes 128<<10`, reasons 0..4, `ErrNoShim` text says Windows-only, `requestStrings` order | server_test.go, protocol tests |
| internal/agent/verdict/listener_{windows,other}.go | windows pipe `\\.\pipe\dataspace-dlp-verdict`; other = `!windows` returning ErrNoShim | none for listeners |
| internal/agent/shim.go | `shimDecider`, `shimLoop` (Listen, ErrNoShim => monitor only), `ServeVerdicts`; agent.go L211 `verdict.New(...)`, L699 `ShimHealthy: a.shim.ShimAttached()` | agent tests |
| internal/policy/model.go | `Policy`, `Action` (Verdict, NotifyUser, ... SanitizeAttachment), `Verdict.Blocks()` (Block, Quarantine, Encrypt) | internal/policy/eval_test.go |
| internal/server/api/scim.go | users only; `scimPrincipal` needs scope "scim"; `applySCIMChange`, `handleSCIMDeleteUser` revoke sessions via `RevokeUserSessions` (separate calls, not atomic, tokens not revoked) | scim_test.go |
| internal/server/store/migrations | latest `0080_patch_trusted_keys.sql`; users.role CHECK owner/admin/analyst/auditor (0001); service_account_tokens has `created_by` (0034); platform_audit/patch_signing_key are deployment-wide (0073/0068) | isolation_test.go list ends at `patch_trusted_keys` |
| internal/server/api guards | `adminOr403` (rollout.go L424), `requireAdmin` (helpers.go L31), `investigatorOr403` (commands.go L45), `triageOr403` (triage.go L20), `Principal.IsAdmin` owner/admin; `Principal.BreakGlass` = SSO recovery session | per-handler *_test.go |
| internal/server/api/status.go + status/status.go | public `GET /api/v1/status`, token-guarded incident writes, `probeSinks` notes include cross-tenant counts | status_test.go |
| internal/server/preflight/preflight.go | `Run(ctx, db, sealer) Report` (schema, key manager, deployment key, sealed values, audit chain); cmd main.go `runPreflight(ctx)` ~L1415 | preflight_test.go |
| internal/server/patch/download.go, patch.go, signing.go | `AuthorizeDownload` presigns by sha, audits `patch.download_granted`; `DefaultPresignTTL 10m`, `MaxPresignTTL 1h`; `SigningPublicKeys`; `maxTicketLife 45d`; no rotation function exists | download_test.go |
| internal/agent/patch/ticket.go, internal/agent/patchtrust.go, client.go L277, config.go | `Trust{Keys,Features,TenantID,DeviceID,Now}.VerifyTicket`; keys from `Identity.PatchSigningKeys` at enrollment only; renewal copies them | ticket_test.go |
| cmd/dssone-server/patchdist.go | `minPatchPresignTTL 1m`, `maxPatchPresignTTL 1h`, `patchContentStore`, `patchKeyAdapter` | objstore_test.go |
| deploy/deploy_test.go | flags must be declared via `flag.XxxVar(&cfg.x,"name"` ; manifest DLP_ vars must appear as quoted strings in cmd/dssone-server; new flags here are not in manifests so only the declaration pattern matters | itself |

Not verified: that anything compiles; the exact `Condition` channel field in `policy/model.go` (read when implementing FEAT-001); `console.go` API-prefix list (FEAT-005 reads it); the Stage 4 pre-change objstore wording (FEAT-006 recovers it from `git show 619b68d`).
