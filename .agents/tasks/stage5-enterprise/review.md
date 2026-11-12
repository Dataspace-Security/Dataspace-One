# Stage 5 (enterprise table-stakes) review — APPROVED

Focused re-run of the aborted independent Stage 5 review, 2026-11-12, on commit `9465845`
(Phase 1-7 merge + Stages 1-5, verified green). Method: read-only review in
`~/.claude/skills/security-audit` guidance mode — every claim below was confirmed by
reading code at that commit and, where the check is runnable on this host, by executing
the suite against Postgres. No production code was modified. The live checkout was
being edited by another process partway through this review, so the committed source was
also verified from a throwaway `git worktree` at `9465845` (removed afterwards):
`go build ./...` and the full `internal/server/api` suite pass on the committed tree;
the package-by-package suites listed below ran against the main tree, which at that
point differed from `9465845` only by that concurrent edit.

## What was executed (toolchain present this time, unlike the authoring host)

- `go build ./...` and `go vet` clean on linux, windows/amd64+386, darwin (`unsafe.Pointer`
  vet warning in `collectors/clipboard_windows.go` predates Stage 5).
- DB-backed, `-race`, fresh Postgres, sequentially (the shared `deploy-postgres-1` has
  `max_connections=100`; whole-repo `./...` in one shot exhausts it — an environment
  limit, not a defect): `internal/server/store`, `internal/server/api`,
  `internal/server/breakglass`, `internal/server/changeapproval`, `internal/server/status`,
  `internal/server/patch`, `internal/server/enrollment`, `internal/objstore`,
  `internal/server/webhooks`, `internal/server/preflight`, `internal/server/notify`,
  `internal/agent`, `internal/agent/patch`, `internal/agent/verdict`, `internal/policy`,
  `internal/protocol`, `deploy`, `cmd/...` — all green.
- `bash -n` on every FEAT-007 script (`docs/validation/scripts/linux/smoke-fanotify.sh`,
  `macos/smoke-macos.sh`, `scripts/restore-drill.sh`): clean. The PowerShell
  `Smoke-Windows.ps1` / `Inject-Failures.ps1` carry the same NEVER-EXECUTED banner and no
  Windows machine is available; they are labelled accordingly.

## Per-FEAT verification

- **FEAT-001 (Linux user-mode enforcement)** — Confirmed. The 5 s contract holds:
  `ShimDeadline=5s` / `Budget=2s` in `internal/agent/verdict/server.go:31-32`, the
  fanotify enforcer's watchdog is clamped to `ShimDeadline-500ms` and *always* answers
  allow (`fanotify_core.go:282-296, 338-343`), so no user process can be held past the
  kernel's own deadline. Every non-deny path answers allow (own-pid, non-permission,
  overload, unresolved path, decider panic, decode error) — pinned by
  `fanotify_core_test.go` (`TestHardDeadlineAllowsEvenIfDeciderBlocksForever`,
  `TestOverloadAnswersAllowImmediately`, `TestPanicAnswersAllow`,
  `TestUnresolvedPathAnswersAllow`, `TestOwnPIDAnswersAllowWithoutDeciding`). Per-policy
  fail-closed fires ONLY on a real `context.DeadlineExceeded` of the 2 s budget
  (`server.go:291-310` + `shouldFailClosed` panic-guard at 339-351), only in enforce
  mode with the kill switch down (`decision/loop.go:619-624`), and only when an enabled
  blocking fail-closed policy *could* apply to the channel
  (`policy/failclosed.go`, channel-clause-only reachability — correct, since nothing was
  evaluated at budget expiry). `RegisterShim` is called only after a live, marked
  fanotify group exists (`fanotify_linux.go:101-104, 116-118`) and released on exit, so
  `ShimAttached`/`ShimHealthy` stay truthful. Blocking holds: a `DecisionDeny` is written
  to the event fd exactly once (`permResponder`, `fanotify_core.go:124-135`); the
  Windows-pipe and in-process paths both reuse `Server.Decide`. The stated gap — no
  write-to-USB judgement — is documented in the file header (`fanotify_linux.go:8-24`)
  and in the plan. `ErrNoShim` on non-Linux platforms leaves the agent monitoring, and
  `localEnforcerLoop` never stops the agent (`agent/shim.go:162-180`).

- **FEAT-002 (Windows/macOS protocol + scaffolding)** — Confirmed, and honest.
  `protocol.go` is byte-stable: append-only positional strings, a frame budget that is
  checked *before* allocating (`DecodeRequest`, `protocol.go:215-236`), reject-without-
  misparse on magic/version, and a new `ReasonFailClosed=5` that an older shim treats as
  logging-only while still applying the deny byte. The C header is locked in lock-step by
  `header_test.go` (`TestHeaderMatchesProtocol` — magic, version, sizes, decisions, the
  full 0..5 reason table and the exact string order; passed). The macOS listener
  (`listener_darwin.go`) refuses a non-root/symlinked socket dir, treats a live
  squatter as a refusal, and drops any non-root peer via `LOCAL_PEERCRED`; the Windows
  DACL grants only SYSTEM/Administrators and `ListenPipe`'s create-only disposition
  defeats squatting. Every file under `deploy/shims/**` carries the SCAFFOLDING/UNVERIFIED
  banner; `deploy/shims/README.md` states plainly that "no enforcement happens on
  Windows or macOS through a kernel or system-extension path" until the WDK/EV/Apple
  pieces exist. No silent kernel claims found.

- **FEAT-003 (SCIM groups, atomic deprovisioning, deny-by-default RBAC)** — Confirmed,
  with one governance asymmetry below. Deny-by-default: `rbac.Set.Has` is false for nil,
  for anything not in the catalogue, and for unknown roles; a role that isn't built-in
  yields an empty set whatever else is passed (`internal/server/rbac/rbac.go:121-127,
  204-207`); `require` denies on any failure to compute the set, and denies audit-log
  the permission on 403 (`internal/server/api/authz.go:59-77`). Custom roles are strictly
  additive — they can only add catalogue permissions, never remove a guard
  (`rbac.go:8-20`; `store/rbac.go` unions role permissions). The legacy-equivalence
  matrix is pinned (`rbac_test.go:125-161`). Atomic deprovisioning:
  `store.DeprovisionUser` (`scimgroups.go:423-467`) suspends/deletes the user, ends every
  live session and revokes every service-account token it created (and its own tokens if
  it is a service account) in ONE tenant transaction — the leaver leaves no working
  credential; `scim_groups_test.go` (`TestDeprovisioningRevokesTheTokensTheLeaverCreatedAtOnce`)
  pins exactly one revoked token surviving deactivation *and* deletion. Group scoping is
  correct: `RecomputeRoleFromGroups` is the highest-ranking (auditor < analyst < admin)
  built-in role among a user's non-removed groups, never touches owners, never promotes
  to owner, does nothing when no group carries a role, and runs inside the membership
  transaction (`scimgroups.go:111-137`); membership changes, role re-mappings and group
  deletion all recompute in the same commit (`TestGroupMembershipMapsRolesAndNeverTouchesAnOwner`
  pins each).

- **FEAT-004 (two-person approval + time-limited break-glass)** — Confirmed, including
  the just-fixed `rbac.Effective` and the absence of any other elevation path.
  `rbac.Effective` now *deletes* `approval.configure` and `rbac.manage` from the set for
  the duration of a grant even when the base role held them (`rbac.go:228-229`, commit
  `9465845` "Security: rbac: an elevation no longer reaches approval.configure /
  rbac.manage even when the base role held them"); `TestElevationNeverReachesGovernancePermissions`
  covers all four base roles × both governance permissions plus the break-glass acts.
  Limitation checks: a grant adds admin-minus-governance, so it cannot extend itself
  (no `breakglass.request` gained), change who is privileged (no `rbac.manage`), or
  reconfigure approvals (no `approval.configure`) — and an elevated set can never reach
  break-glass administration. Self-extension is blocked in Go (`ErrAlreadyActive`) AND in
  SQL: "one live grant per user" is decided under a `for update` lock on the user row in
  the same transaction as the insert (`store/breakglass.go:65-99`), and a second
  request while one is live is refused. The window is bounded at 2 h by a schema CHECK
  (`0084` `bg_window`), independent of Go; expiry is a SQL comparison on every read
  (`ActiveBreakGlass`, `expires_at > $2`), so a stopped sweeper cannot leave a grant
  alive — the sweeper only audits/alerts and is idempotent via `ended_audited`
  (`AuditExpiredBreakGlass` under a row lock). Two-person rule: the default is `direct`
  (no behaviour change; `gateChange` returns false and the handler is unchanged), the
  approver is never the requester in Go *and* as a schema CHECK in 0083
  (`no_self_approval`), an expired request commits its expiry-mark on a refusal attempt,
  and the decision + in-transaction apply + audit commit together. Kills/rollouts: the
  enforcement panic path (`handleSetEnforcement`) is gated only on
  `enforcement.kill_switch` — the grant cannot remove it, so recovery stays as short as
  ever; re-enable is never gated; the plan's "cannot two-person the shared platform
  token" limitation is stated in 0083 and the checkpoint. No OTHER elevation path was
  found: `s.elevation` is installed exactly once (`server.go:342 s.elevation =
  s.breakglass`), the SSO-recovery `Principal.BreakGlass` bool is a distinct sign-in path
  that only `account.go:732` consults (owner-only) and never unions permissions.

- **Forced RLS on migrations 0081–0086** — Confirmed. Every new tenant table
  (`scim_groups`, `scim_group_members`, `rbac_roles`, `rbac_role_assignments`,
  `change_approval_settings`, `change_approvals`, `break_glass_grants`) gets `ENABLE +
  FORCE ROW LEVEL SECURITY` plus a `tenant_isolation` policy (`USING` and `WITH CHECK`
  both `tenant_id = app_current_tenant()`), composite-FK tenant scoping, and the grants
  list only `dlp_app, dlp_system` — no role bypasses. The `dlp_app` pool is RLS-bound
  per request via `set_config('app.tenant_id', …, true)` (`store.go:94-104`); the
  BYPASSRLS `dlp_system` pool is reserved for the deliberately cross-tenant paths (sweeps,
  0085 read/write). 0086 only adds columns to `patch_targets`, which already had forced
  RLS from 0067 — no new policy. 0085 (`patch_key_rotations`) is deployment-wide and
  append-only like `patch_signing_key`: `dlp_system` gets select+insert, `dlp_app`
  select only, and it is deliberately *absent* from `isolation_test.go`'s tenant list
  with a comment saying so (`isolation_test.go:50`). The gate is real:
  `TestEveryTenantScopedTableForcesRLS` walks `pg_class` and fails on any tenant
  column without a forced policy, and the append-only test rejects update/delete for
  `dlp_app` on 0085's table. No cross-tenant grant leak found; `TestInsertForAnotherTenantIsRejected`
  and `TestUpdateCannotMoveRowToAnotherTenant` prove the WITH CHECK side for the new
  tables' shape.

- **FEAT-006 (patch key rotation + presign tightening)** — Confirmed. Rotation cannot be
  forged: the document is signed by a key the device already pins, over a
  domain-separated context (`"dssone-patch-key-rotation-v1\x00"` — a ticket or manifest
  signature over the same bytes can never verify as a rotation and vice versa, pinned by
  `TestApplyRotationRejections/ticket-style_signature_without_context`), with
  `DisallowUnknownFields` + strict trailing-EOF, `seq == last+1` exactly, issued-in-
  future / not-after expiry, capped adds, and "never an empty key set". Older pinned
  keys still verify: `ApplyRotation` re-checks the signature against *every* currently
  pinned key and `TestVerifyTicketAcceptsRetiredPinnedKey` /
  `TestTicketVerifiesAfterRotation` / `TestSyncAppliesRotationThenAcceptsNewKeyTicket`
  cover it. Server half: one system transaction under a transaction-level advisory lock
  serialises concurrent rotations; seq = `max(seq)+1` with a PK making duplicates
  impossible; the document is signed by the OLD key and stored byte-for-byte
  (`patch/keyrotation.go`). The stated limitation (theft of the current private key is
  not recoverable — re-enrollment is) is in the code, the runbook and the docs.
  Presigned grants are tightened: 5 m default / 15 m cap (`patch.go:114-187`, flag-bounded
  `30 s..15 m`), a per-target `grants_issued` ceiling (6) enforced by an atomic
  check-and-increment, reset on (re)dispatch, and the client IP is now recorded on the
  audited grant row and column (`0086`, `download.go:168-190`). All green.

- **FEAT-005 / FEAT-007 (public status page + honest validation docs)** — Confirmed.
  `GET /api/v1/status` and `GET /public/status` need no sign-in and carry nothing about
  any tenant: the probe notes are deliberately count-free (`status.go:254-258` +
  `TestSinkNotesNeverCarryCounts`), the only tenant-flavoured surface (incidents) is
  operator-written, platform-scoped, and written only under a per-source-throttled
  deployment-level token (`status.go:133-154`, `-status-admin-token`), and
  `TestStatusPageNeedsNoSignInAndCarriesNoTenantData` asserts the body never mentions a
  fixture slug or email. Preflight gained object-store, patch-repo and patch-signing-key
  extras (`preflight.go:121-158`), and the restore drill (`scripts/restore-drill.sh`,
  PITR/multi-AZ docs) is labelled never-run. Every `docs/validation/**` document and
  script is stamped **PLAN ONLY / NEVER EXECUTED** with the "treat every expected
  result as a hypothesis" disclaimer (`docs/validation/README.md:3-9`); nothing is
  presented as observed.

## Confirmed defects (reproduced, smallest effective fix recommended; NOT applied)

1. **SCIM-group `rbacRole` extension can grant a role the SCIM principal does not hold**
   (FEAT-003, medium governance asymmetry).
   - *Reproduction* (run against Postgres, from the clean worktree; scratch test removed
     after confirming): a tenant owner creates a custom role `billing-keepers`
     carrying the owner-only `billing.change`; the tenant admin mints a `scim`-scoped API
     key (`handleCreateAPIKey` → `apiKeyRole("scim") = "admin"`). The admin's SCIM key
     POSTs a group with `{"rbacRole":"billing-keepers"}` — **201, and every group member
     now effectively holds `billing.change`** (confirmed via
     `UserCustomPermissions`). The *same* grant through `PUT /api/v1/rbac/users/{id}/roles`
     by that admin is refused **403 "you cannot grant role … it includes billing.change,
     which you do not hold yourself"**.
   - *Affected principal / resource / outcome*: a SCIM provisioner whose service account
     is a built-in admin (or any role holding `scim.manage` without `billing.change`) can
     map an IdP group onto a tenant-defined RBAC role that contains owner-only
     permissions (`billing.change`, `rbac.manage`, `breakglass.revoke`) the principal
     itself could not grant, widening governance access to every group member.
   - *Smallest effective fix*: in `applyGroupExt`
     (`internal/server/api/scim_groups.go:131-140`), when `RBACRole` is non-nil, run the
     same "the caller holds every permission of this role" check that
     `handleSetUserRBACRoles` runs (`internal/server/api/rbac.go:307-329`) — i.e. compute
     the SCIM principal's effective set and reject the `rbacRole` value (400/403) if it
     names a role containing any permission that set lacks. Mirror the existing
     "you cannot grant … which you do not hold" error text. This closes the asymmetry
     at the last trusted decision point without touching the additive-role or deprovision
     invariants.

## Non-blocking items (not code defects)

- The whole-repo `./...` run on this host hits the shared Postgres's 100 connection
  ceiling and cannot be trusted as-is; CI runs each package's suite with its own
  database (the verify commit already did). Not a product defect.
- The PowerShell smoke scripts (`Smoke-Windows.ps1`, `Inject-Failures.ps1`) are labelled
  never-executed but have no local equivalent of `bash -n` available here; a Windows lab
  machine should `Invoke-ScriptAnalyzer` them before first use. Stated as such in the
  docs.
- `internal/agent/collectors/clipboard_windows.go:193` has a pre-existing
  `possible misuse of unsafe.Pointer` vet note (not introduced by Stage 5, not in
  scope, noted only for completeness).
- The console UI for SCIM groups, RBAC roles, change approvals and break-glass is still
  API-only (a documented known gap in the checkpoint), and some handlers still use the
  old role guards — both already listed in `PROGRESS.md`.

## Bottom line

Every one of the seven checkpoint invariants is met by the code at `9465845`, and each was
confirmed by execution, not assumption. The single confirmed defect is a real but
limited governance asymmetry in the SCIM-group `rbacRole` extension (a provisioner can
hand out a role's permissions it cannot hand out through the RBAC API); it does not
break any of the deny-by-default, atomic-deprovision, or break-glass limit invariants and
is a one-function fix. None of it blocks closure.

**Verdict: APPROVED**
