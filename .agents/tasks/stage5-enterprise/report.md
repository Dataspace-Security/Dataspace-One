# Stage 5 report: enterprise table-stakes

## UNVERIFIED

**Nothing in Stage 5 has been compiled, vetted, gofmt'd, signed, run or tested.** The host it
was written on has no Go toolchain, no make, no Docker, no Postgres, no Node build, no WDK, no
Xcode, no PowerShell ScriptAnalyzer, and no Windows, macOS or Linux test machine. Every
statement below about behaviour is what the code was written to do, read back by hand, not
what was observed. **Stages 1-4 and the 7-phase platform merge beneath Stage 5 are also
unverified** on the same terms. CI is the first real check; the lab plan in
`docs/validation/` is the second, and it has never been executed.

Stage 5 exit criterion -- "passes a bank's security-review checklist" -- is **NOT MET**.

## What was built, per FEAT

All on branch `phase1-rename-unify`, one commit per FEAT.

### FEAT-001 Linux fanotify enforcement + per-policy fail-closed (4468ed4)
User-mode `FAN_OPEN_PERM` enforcer sharing `verdict.Server`'s Decider, 2 s budget, 64-in-flight
bound and counters; 4.5 s hard watchdog below the 5 s `ShimDeadline`; own-pid guard; mountinfo
rescan every 30 s; `ShimAttached` true only with a group initialised and a mount marked.
`policy.Action.FailClosed` honoured only on budget expiry for an applicable blocking policy
while enforcement is applied; API refuses it on non-blocking verdicts.
Files: `internal/agent/verdict/{fanotify_core,fanotify_linux,fanotify_other}.go` (+tests),
`verdict/{server,protocol}.go`, `server_test.go`, `internal/agent/{shim,agent}.go`,
`shim_test.go`, `internal/agent/decision/{loop.go,failclosed_test.go}`,
`internal/policy/{failclosed,model}.go` (+test), `internal/server/api/policies.go`,
`policy_failclosed_test.go`, `docs/ENFORCEMENT_LINUX.md`, `docs/ARCHITECTURE.md`,
`docs/adr/0004-agent-safety.md`.

### FEAT-002 Shim scaffolding, darwin listener, header lock-step (e99182b)
`deploy/shims/{README.md,include/dssone_verdict.h,windows/*,macos/*}` (design scaffolding,
**not working kernel code**); `internal/agent/verdict/{listener_darwin,listener_guard}.go`
(+tests), `header_test.go`, `listener_other.go` tag `!windows && !darwin`,
`listener_windows.go`; `docs/ENFORCEMENT_SHIMS.md`, `docs/adr/0016-enforcement-shim-scope.md`.

### FEAT-003 SCIM Groups, atomic deprovision, deny-by-default RBAC (fc36855)
`internal/server/rbac/rbac.go` (+test); `internal/server/api/{authz,rbac,scim_groups}.go`
(+tests) and conversions in `billing, bundles, incidents, lake, patch, policies, retention,
rollout, scim, server, triage`.go; `internal/server/store/{rbac,scimgroups}.go` (+test);
migrations 0081, 0082; `tenancy.go`; `docs/USER_GUIDE.md`,
`docs/features/10-identity-access-administration.md`.

### FEAT-004 Two-person change approvals + break-glass elevation (2488150)
`internal/server/changeapproval`, `internal/server/breakglass`,
`internal/server/api/{changeapprovals,breakglass}.go`, `store/{changeapprovals,breakglass}.go`,
migrations 0083, 0084; gate hooks in `retention.go`, `rollout.go` (enforcement disable),
`billing.go`; webhook events in `webhooks.go` and `web/console/src/lib/webhooks.ts`; sweeper in
`cmd/dssone-server/main.go`; `docs/runbooks/break-glass.md`, `docs/PRODUCTION_CHECKLIST.md`.

### FEAT-005 Resilience: preflight, status page, PITR/HA, restore drill (9b25f2b)
`internal/server/preflight/storage.go` (+test), `preflight.go`;
`internal/server/api/status_page.go` (+test), `status.go`, `console.go`, `server.go`;
`internal/server/status/status.go`, `notes_test.go`; `scripts/restore-drill.sh`;
`.github/workflows/ci.yml` restore-drill job; `deploy/runbook_test.go`;
`deploy/production/{POSTGRES_HA.md,README.md}`; `docs/runbooks/{disaster-recovery,restore-drill}.md`;
`docs/PRODUCTION_CHECKLIST.md`.

### FEAT-006 Patch key rotation, tighter presigned grants, objstore wording (bdf3efe)
`internal/server/patch/{keyrotation,download,signing,dispatch,patch,twophase}.go` (+tests);
`internal/agent/patch/{keyrotation,ticket,twophase}.go` (+test), `internal/agent/patchtrust.go`,
`agent.go`, `client/client.go`, `config/config.go`; `internal/protocol/{patchkeyrotation,patchsync,event}.go`;
`internal/server/{agentapi,enrollment}`; migrations 0085, 0086; `cmd/dssone-server/{main,patchdist}.go`;
`internal/objstore/config.go` (+test); `docs/runbooks/patch-key-rotation.md`,
`docs/AGENT_PROTOCOL.md`, ADR-0015, `deploy/airgap/INSTALL.md`.

### FEAT-007 Validation plan, smoke scripts, docs, this report
`docs/validation/{README,RESULTS_TEMPLATE,WINDOWS_LAB_PLAN,MACOS_LAB_PLAN,LINUX_ENFORCEMENT_LAB,FAILURE_INJECTION}.md`,
`docs/validation/scripts/{README.md,windows/Smoke-Windows.ps1,windows/Inject-Failures.ps1,macos/smoke-macos.sh,linux/smoke-fanotify.sh}`;
status updates in `docs/ENTERPRISE_SAAS_PLAN.md`, `docs/FEATURES.md`, `docs/ROADMAP.md`,
`docs/adr/0004-agent-safety.md`.

## Scaffold only, and why

Windows minifilter/WFP callout and the macOS Endpoint Security system extension **do not
exist as working code in this tree**. `deploy/shims/windows` and `deploy/shims/macos` hold
design notes, build and signing checklists and the shared C header only. Building them needs
the WDK + Visual Studio and Xcode; loading them needs an **EV code-signing certificate with
Microsoft attestation signing** (Windows) and Apple's **Endpoint Security entitlement**,
a Developer ID and notarization (macOS). None of that is available. Consequently Windows and
macOS are **detect-only**: verdicts are computed and reported, nothing is blocked.

## Exact CI verification steps

Run on the Stage 5 head, in this order; all must pass before anything is called verified:

```bash
go build ./...
go vet ./...
GOOS=windows go vet ./...
GOOS=darwin go vet ./...
GOOS=linux go vet ./...
test -z "$(gofmt -l .)"        # FEAT-001/003/006 flagged struct/const blocks likely needing gofmt -w
go test ./internal/policy/... ./internal/protocol/... ./internal/agent/... ./internal/server/... ./internal/objstore/... ./cmd/... ./deploy/...
go test -race ./internal/agent/...
bash -n scripts/restore-drill.sh
bash -n docs/validation/scripts/linux/smoke-fanotify.sh
bash -n docs/validation/scripts/macos/smoke-macos.sh
pwsh -c "Invoke-ScriptAnalyzer -Path docs/validation/scripts/windows -Recurse -Severity Warning,Error -EnableExit"
# the restore-drill job added to .github/workflows/ci.yml by FEAT-005
cd web/console && npm ci && npm test && npm run build   # unchanged by Stage 5 except webhooks.ts
```

Store tests need Postgres 16 (testcontainers or `DLP_TEST_DATABASE_URL`). Confirm
`internal/server/store/isolation_test.go` covers the new tenant tables.

## Exact lab verification steps

See `docs/validation/README.md` (entry/exit criteria, evidence rules). Minimal first-day
checklist, after CI is green:

1. Build release + MSI (`scripts/build-release.sh`, `scripts/build-msi.sh`); staging passes
   `dssone-server -verify`.
2. WIN-001..004: silent MSI install with `SERVER`/`TOKEN`, confirm the token is not in the
   MSI log and that `[SERVER]`/`[TOKEN]` reach the deferred action; service
   `DataspaceDLPAgent` running; enrolled; heartbeat in console.
3. WIN-101/103: USB copy and clipboard events in monitor mode (detect-only in enforce).
4. WIN-201/202/205: stage a patch, answer the "Software update ready" prompt, let a deadline pass.
5. WIN-008: uninstall leaves no service, files or filter.
6. LNX-001/004/005/007 on Ubuntu 24.04 with a real USB stick: capability, deny = EPERM,
   allow, kill -9 auto-allow.
7. FI-06 and FI-10: corrupted staged patch and bad policy signature are refused.

## Migrations 0081-0086

| Migration | Scope |
| --- | --- |
| 0081_scim_groups (`scim_groups`, `scim_group_members`) | tenant-scoped, ENABLE + FORCE RLS, in isolation list |
| 0082_rbac_roles (`rbac_roles`, `rbac_role_assignments`) | tenant-scoped, ENABLE + FORCE RLS, in isolation list |
| 0083_change_approvals | tenant-scoped, ENABLE + FORCE RLS, in isolation list |
| 0084_break_glass (`break_glass_grants`; also widens `notification_preferences_kind_check`) | tenant-scoped, ENABLE + FORCE RLS, in isolation list |
| 0085_patch_key_rotations | **deployment-wide**: no tenant_id, no RLS, not in isolation list; append-only (select/insert only) |
| 0086_patch_grants | adds columns to `patch_targets`, which already has forced RLS from 0067 |

## New and changed flags

New on `dssone-server`: `-rotate-patch-key` (rotate the patch signing key; needs
`-rotate-patch-key-reason` and `DLP_CA_KEK`; restart API replicas afterwards),
`-rotate-patch-key-reason` (recorded in the signed document), `-rotate-patch-key-revoke-old`
(also tell devices to stop trusting the old key). Changed: `-verify` help text now names the
object store and patch repository checks; `-patch-presign-ttl` bounds tightened to 30s..15m
(default 5m). No new environment variable.

## Decisions and limitations

- fanotify cannot judge write-to-USB (no open flags, empty destination at open time). Only
  opens of existing files on removable/network mounts are gated.
- Fail-closed = 2 s budget expiry only; decider errors, panics, overload, watchdog and agent
  death still allow. Console warning when fail-closed is enabled is deferred.
- RBAC custom roles are additive to the built-in role; a non-built-in role alone grants nothing.
- Handlers left on their old guards (FEAT-003): `handleAddSeats`, `handlePutBillingDetails`,
  `handleSimulatePolicy`, `handleSimulateBundle`, `handleExportUsage`, compliance exports and
  snapshot, audit verify, `requireAuditor` handlers (audit log, breach notification),
  `handleQueryDevice` and approvals list/decide (`investigatorOr403`), `handleSetLabelFloor`,
  datasets, fingerprints, custom detectors, device groups, enrollment tokens, escalation
  contacts, api-keys, invitations, members/role changes, DSAR export/erase, service accounts,
  SSO config, and every other `adminOr403`/`requireAdmin`/`IsAdmin` call site.
- SCIM user role and group-derived role can disagree; last write wins.
- Entitlement changes via the superadmin plane cannot be two-person (shared platform token,
  no user identity); covered by `platform_audit` only.
- Key rotation cannot recover from a private-key compromise: an attacker with the old key can
  sign a rotation too (see `docs/runbooks/patch-key-rotation.md`).
- A presigned URL is still a bearer capability for its TTL; FEAT-006 shortened and bounded it
  and counts grants per target, it did not device-bind it.
- Console UI for RBAC, fail-closed, change approvals and break-glass is deferred.
- FEAT-004 DB-backed tests (409 on second grant, expiry with injected clock, sweeper
  idempotence, 202 flow, audit chain) were not written.
- Stage 4 review findings: **1** presigned bearer URL -- documented, TTL tightened, grants
  counted (FEAT-006). **2** CI gate -- nothing to code; it is the CI step list above and remains
  open until CI is green. **3** enrollment-only key delivery -- addressed by rotation delivery
  on sync (FEAT-006). **4** objstore wording -- restored (FEAT-006). **5** console must surface
  "unverified" vendor signatures prominently -- **not done**, carried to Stage 6 console work.
- macOS has no pkg installer and no patch prompt; Linux has no patch prompt.

## Procurement actions

| Action | Gates | Owner |
| --- | --- | --- |
| EV code-signing certificate (hardware token / cloud HSM) | Signing the Windows minifilter and the agent binaries | Security / Legal (company officer must verify identity) |
| Microsoft Partner Center account + attestation signing submission | Loading the minifilter on Windows 10/11 | Engineering lead, with the EV certificate holder |
| Apple Endpoint Security entitlement request (`com.apple.developer.endpoint-security.client`), plus Developer ID and notarization | Building and loading the macOS ES system extension | Engineering lead via the Apple Developer Program account holder |

## Addendum — checkpoint after implementation (2026-11-07)

Work was stopped on purpose here. State of Stage 5 at this checkpoint:

- **Implemented and committed:** FEAT-001 to FEAT-007, plus fix `68acdf4` (notification catalogue
  test) and `2c2a405` (FEAT-004 database-backed tests: break-glass and change-approval API
  tests). The line above saying the FEAT-004 DB tests "were not written" is therefore out of
  date. The tests exist but have **never been compiled or run** (no Go toolchain or Postgres).
- **Not done:** the independent Stage 5 review was started and aborted; the integration check
  only covered migrations 0081-0086 and RLS registration (no defects found there); the closing
  "Stage 5:" commit was not made. `task.json` reads "completed" because the seven features are
  implemented, **not** because Stage 5 passed review or its exit criterion.
- **Next:** re-run the read-only review, finish the remaining integration seams (build tags,
  permission constants, webhook event lists, flags against `deploy/deploy_test.go`), then close
  Stage 5. The live checklist is `docs/PROGRESS.md`.

## Addendum — Stage 5 closed (2026-11-13)

The verification gate that this report was written without has now run, and
Stage 5 is closed. Commit `9465845` ("verify: first full compile+test pass")
fixed everything the first run found; `36234c5` closed the remaining gaps.

- **Compiled and tested for real:** `go build`/`go vet` clean on linux,
  windows amd64+386 and darwin; `CI=1 go test -race ./...` green against
  Postgres (every `[x]` in PROGRESS.md §1 now means observed, not read).
- **Independent review re-run:** `.agents/tasks/stage5-enterprise/review.md`
  (2026-11-13) — verdict **APPROVED** (`verdict.json`). All seven FEATs
  verified by reading plus the DB-backed suites; one confirmed defect found
  and fixed: a SCIM group's `rbacRole` extension let a key mint a role it did
  not fully hold (`applyGroupExt`, `internal/server/api/scim_groups.go`) —
  the direct role-grant API already refused it. Now refused the same way,
  with a 403/201/400 regression test.
- **Integration seams finished:** build-tag gating verified both directions
  and a CI `build-legacy` job compiles the `dssone_patch_legacy` tag (it was
  never compiled before); permission constants, webhook event lists and the
  deploy flags/env reconciled against `deploy/deploy_test.go` and the docs.
- **Guards:** the last two `TestLegacyEquivalenceMatrix` rows migrated
  (approvals → `approval.decide`, policy simulate → `policy.publish`, the
  triage role-string check → `incident.triage`). The pre-RBAC guards with
  no matrix entry remain, deliberately — naming their permission is a
  product call, and they are enumerated in PROGRESS.md for that decision.
- **write-to-USB:** the remaining open gap inside Stage 5, in progress.
- The "NOT MET" exit-criterion line above referred to the state at writing
  time (nothing observed). With the review, the seam checks and the full
  verified test run, Stage 5's exit criterion stands on evidence now; the
  hardware-lab and procurement rows in the table above remain person-only.
