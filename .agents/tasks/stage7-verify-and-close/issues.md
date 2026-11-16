# Design-decision issue stubs
Source: 2026-11-13 deep review @ 33ae96f — e2e/out/deep-review/CONSOLIDATED-FINDINGS.md (H2, H5, H7, M9, M3
+ H4-sibling M3) and its cluster reports (agent-enforcement, dlp-policy-bundle-rollout,
auth-rbac-breakglass, commercial-ops). Each item is a team decision, not a mechanical fix.

## ISSUE-1: Browser channel (the only live blocking path) has no fail-closed
- Severity HIGH / agent-browser.
- Evidence: `grep -rn FailClosed internal/agent/browser/` = 0; 3s budget timeout → allow
  (`internal/agent/browser/server.go:563-569`); per-policy `fail_closed` exists only on the kernel
  verdict path (`verdict/server.go:301-306`) which has no driver yet.
- Design decision: choose the guarantee. Either extend `browser.Server.decide` with the same
  optional fail-closed hook (consulted only on 3s `Budget` expiry, scoped to blocking verdicts) or
  document that the web channel is intentionally fail-open-only (a slow decider/relay must never
  lock users out of their browser). The two postures give opposite answers to "does fail_closed
  mean what the tenant thinks it means".
- Recommended option: add the hook, mirroring the verdict path (safe direction: deny on timeout
  for blocking verdicts, exactly what the tenant opted into). Alternative: document the exclusion
  and drop `fail_closed` from web-channel docs/UI.
- Suggested test (TDD entry point): browser server test — budget expiry + `fail_closed` blocking
  policy ⇒ deny recorded as fail-closed; non-blocking verdict and relay-down (not timeout) ⇒ allow;
  mirror `TestFailClosedDoesNotApplyToOverload` (`verdict/server_test.go:588,630`).
- Acceptance:
  - [ ] `browser.Server` consults the fail-closed hook on budget expiry only, gated on `Verdict.Blocks()`
  - [ ] Non-blocking verdicts still fail open on timeout
  - [ ] Docs/UI state which channels honor `fail_closed`
  - [ ] Test pins both directions (deny on expiry, allow on relay-down)

## ISSUE-2: Rollout health counters are process-lifetime and wedge promotion gates
- Severity HIGH / rollout.
- Evidence: `a.crashes` (`internal/agent/agent.go:99,390,416,702`) and verdict `timeouts`
  (`agent/verdict/server.go:92,296`) never reset on bundle install; `HealthForRing` attributes them
  to `bundle_version >= v` (`internal/server/store/rollout.go:382-401`) — a device that crashed 6×
  under v10 stalls the v11 gate at 33% > 5% crash threshold.
- Design decision: choose where "health evidence belongs" lives. Reset agent counters on successful
  `cache.Install`/`Rollback` (client-side, small, matches process-lifetime semantics) or keep
  counters agent-side and attribute per-bundle on the server (heartbeat delta since the device's
  `bundle_version` changed, `health_events_dropped` pattern in `store/devices.go`).
- Recommended option: reset on install (and on the agent's own rollback) — 2-line change, un-wedges
  the gate; also surface "crashes pre-date this version" in `Assessment.Reason`. Alternative:
  server-side per-bundle counters (robust to agent restarts, much larger surface).
- Suggested test: agent unit test — install v2 ⇒ next heartbeat reports 0 crashes despite prior
  increments; rollout test — ring with a device that crashed under v10 promotes v11 without halting.
- Acceptance:
  - [ ] `a.crashes`/`timeouts` reset on successful bundle install and on rollback
  - [ ] `HealthForRing` no longer wedges on pre-install evidence; wedge scenario in a test
  - [ ] `Assessment.Reason` explains stale-counter gate hits (until the reset ships to the fleet)
  - [ ] Docs note that upgrading agents is required to clear old counters

## ISSUE-3: Break-glass grant is silently weaker than documented (legacy role guards)
- Severity MEDIUM-HIGH / auth-rbac.
- Evidence: the grant is folded into `rbac.Effective` and honored by every `s.require(perm)`, but
  `requireAdmin`/`requireRole` (`internal/server/api/helpers.go:31-67`) test only `IsAdmin()`/`Role`
  and ignore the grant — so elevated analysts get 403 on API keys, OIDC/SSO, webhooks, invites,
  billing admin, enrollment, compliance (dozens of call sites).
- Design decision: make the grant uniformly effective, or document exactly which surfaces a grant
  does not reach. A full permissions-vocabulary port (one named perm per legacy surface) is heavy;
  honoring the live grant inside the two legacy guards is ~2 lines and cannot add power beyond a
  real admin (the grant is admin-set-minus-governance), matching the documented promise.
- Recommended option: make uniformly effective — have `requireAdmin`/`requireRole` admit a holder of
  a live break-glass grant (check the elevation alongside `IsAdmin()`). Alternative: keep the split
  and publish the "grant does not reach" surface list + UI hint on the break-glass page.
- Suggested test: e2e — activate a grant as analyst, then call one API-keys and one webhooks
  admin endpoint: expect success under grant, 403 after grant expiry.
- Acceptance:
  - [ ] Elevated principal passes `requireAdmin`/`requireRole`-gated surfaces during the grant
  - [ ] Expiry/revocation still 403s (SQL expiry untouched)
  - [ ] Docs/UI state the grant's effective scope truthfully
  - [ ] Audit row or test pins that the grant adds no permission beyond admin-minus-governance

## ISSUE-4: Plan→`tenant_entitlements` sync is one-way; downgrades keep paid features live
- Severity MEDIUM / billing-entitlements.
- Evidence: `planChange` (`internal/server/api/billing.go:325-402`) and period-end `Transition` write
  only `tenants` plan/cycle/seat columns; the entitlement row is seeded once at sign-up from the
  trialed plan (`store/signups.go:202-212`), so a Team→Starter tenant keeps team features in the
  bundle compiler (`bundle/features.go`), SIEM worker (`TenantAllows`), and meter.
- Design decision: choose the reconciliation semantics — rewrite the row's `allowed_features` to
  `IncludedFeatures(newPlan)` minus tracked super-admin a-la-carte grants (paid add-ons survive the
  plan downgrade; record the grant so the rewrite keeps it) or delete the row and let the
  "no row ⇒ plan defaults" path own downgrades (simpler, but silently drops paid a-la-carte grants).
- Recommended option: rewrite-with-grants-preserved on every plan apply (immediate, converted,
  and sweep-switch) plus sign-up conversion. Alternative: delete-and-default, accepting that
  add-on purchases must be re-granted after a downgrade.
- Suggested test: trial-of-Team → convert to Starter ⇒ next bundle resolves `ai_prompt` off,
  `TenantAllows(siem)` false, meter emits no `ai_prompt` line, and a superadmin-granted add-on
  survives.
- Acceptance:
  - [ ] `planChange` apply + sweep `OutcomeSwitched` rewrite/delete the `dlp` entitlement row
  - [ ] A-la-carte grant behavior chosen and pinned in the test above
  - [ ] No plan≠row divergence remains in either direction (downgrade and platform-created tenants)
  - [ ] Console, fleet bundle, and invoice agree after a downgrade

## ISSUE-5: Tenant signing-key rotation has no path (`retired_at` is dead schema)
- Severity MEDIUM / policy-PKI.
- Evidence: `tenant_signing_keys.retired_at` exists (`internal/server/store/bundles.go:20`,
  query `where retired_at is null`) but no handler/executor sets it; agents only verify against
  the live key, so rotating would strand every pinned agent on its current bundle forever.
- Design decision: choose the rotation protocol — an owner-gated rotate handler that retires the
  active key, re-signs the *current head bundle* with the new key, and ships the new public key to
  agents (enrollment/heartbeat) with a dual-key grace window where `Verify` accepts both; or
  explicitly document lock-in ("one signing key per tenant, ever") and drop the dead column.
- Recommended option: ship the rotate handler with re-sign + grace window (the column already
  anticipates this; a first real rotation is currently a fleet-stranding incident). Alternative:
  document the single-key lock-in and remove/repurpose `retired_at`.
- Suggested test: rotation test — key B issued, key A retired, head bundle re-signed with B;
  agent verifies B-signed bundle; A-signed bundle still verifies inside the grace window and is
  refused after; anti-rollback (`ErrRollback`) unaffected.
- Acceptance:
  - [ ] Owner-gated `rotate` handler sets `retired_at` and re-signs the current head bundle
  - [ ] Agents receive the new public key and verify both keys during the grace window
  - [ ] Pinned agents are not stranded — a rotated fleet can still advance bundles
  - [ ] Docs state the rotation procedure (or the lock-in, if that is chosen)
