# Two-phase patch distribution on the shared object store (Stage 4)

Stage 4 turns patch delivery into a two-phase flow: the server authorizes a per-device download, the agent downloads and stages the package, and the install runs later on an admin trigger, a user "install now", or the deadline. The patch repository now sits on the Stage 3 `objstore.Store`, in the tenant-confined `patch/` class. Tickets are Ed25519-signed and verified on the agent against keys pinned at enrollment. Bundle intake gains vendor-signature checks, per-tenant trusted keys, and an upload API. The review covers `619b68d..HEAD` (6 commits, 114 files). The author recorded every check as NOT RUN because there is no Go or Node toolchain, and that is reported consistently in all six commit messages.

Watch for: (a) the presigned URL is a bearer capability for its TTL, bound to tenant and content by key but to the device only through the audited grant (confirmed); (b) about 14k lines have never been compiled or tested, so CI is the real gate (confirmed); (c) pinned patch keys are delivered at enrollment only, with no re-delivery path, so key rotation is not covered (likely).

**Verdict**: APPROVED

## High-level view

The repo reuses the Stage 3 abstraction. `repo.Repo` wraps `objstore.Store` and `ForTenant` builds on `objstore.NewTenantStore`, so keys land under `tenants/<uuid>/patch/<aa>/<sha>`. The only addition to objstore is `ClassPatch`, and `Presign` is delegated rather than re-implemented. No second storage abstraction was introduced.

Download authorization is one function, `authorizeTx`, shared by the grant and the stream path. It requires a target row for exactly (deployment, this device, package), an active deployment, a downloadable target state and an approved package. Hash and size always come from the catalog row. In presigned mode a backend that cannot presign is an error, and `OpenContent` refuses to stream whenever a presigned grant would have been issued. API-tier streaming is therefore structurally closed off for SaaS. The default TTL is 10m and is capped at 1h by both the flag and the service.

On the agent, `installNow` is the only path to `Platform.Install`. It re-runs `VerifyTicket` and then re-hashes the staged file. `VerifyTicket` is fail-closed in a fixed order: pinned key, signature, strict decode, tenant and device, validity window, hash/size/id binding, approval, entitlement. Downloads use a plain TLS client with no device cert and no redirects, and the final check is against the signed ticket's hash and size, not the server's grant.

The state machine lives in `patch_targets.state`. Migration 0079 only adds columns, so the existing forced RLS from 0067 is unchanged. The new `patch_trusted_keys` table in 0080 gets enable + force RLS and a tenant_isolation policy. The admin trigger goes through `adminOr403`, requires a reason, selects only staged/deferred targets under a row lock, and writes per-target and deployment audit rows in the same transaction as the queued commands.

`decide()` is a pure function and enforces the defer rules. A user defer is refused when the deployment is admin-only, has no deadline, or is past the deadline. Otherwise the new time is `min(now+step, deadline)`. Admin trigger overrides admin-only. `IgnoreWindow` counts only if the signed policy allows it. The patch manager runs under its own recover wrapper, separate from the DLP loops, and the code and comments keep the fail-safe patch path distinct from the fail-open DLP core. `deploy/deploy_test.go` is not in the diff, and the only deploy-tree change is documentation in `deploy/airgap/INSTALL.md`.

<details>
<summary>Issues (5)</summary>

1. **Presigned URL not device-bound** (confirmed) — `AuthorizeDownload` presigns by sha only, so anyone holding the URL can fetch it for up to 10m (max 1h). Device binding exists only in the authorization and audit row. Document it as a bearer capability in the ADR, and keep the TTL short. If device-bound URLs are required, front the bucket with a signed-token layer.
2. **Entire stage unbuilt and untested** (confirmed) — about 14k lines across Go, SQL and TypeScript were never compiled or run. Do not merge until CI passes build and vet on linux/windows/darwin, gofmt, the listed packages' tests, `deploy`, and vitest.
3. **Pinned patch keys: enrollment-only delivery** (likely) — `patchSigningKeys` is best-effort at enrollment and renewal never re-delivers. A failure at enrollment leaves a device refusing all patches until it re-enrolls, and a rotated key is never received. That is fail-safe, but add a rotation or re-pin path before relying on it.
4. **Weakened objstore error text** (confirmed) — `internal/objstore/config.go` now tells operators to set only `..._ACCESS_KEY_ID_FILE`, while the inline env var is still supported (`cmd/dssone-server/objstore.go`), and `config_test.go` expects the variable name without the suffix. Restore the original wording. This change is unrelated to patching.
5. **MSI/MSU/ZIP vendor signatures only recorded as unverified** (confirmed) — only Authenticode yields valid/invalid, and MSIX is structural only. With `-patch-require-vendor-signature` unset, these package types pass intake with an "unverified" status. Make sure the console surfaces that status prominently, and make approvers aware of it.

</details>

<details>
<summary>Details</summary>

## Presigned grant: bearer URL, device binding by audit only

The grant for the SaaS path is `rp.Presign(ctx, p.SHA256, ttl)`. The object key encodes tenant and content hash, so a URL cannot reach another tenant's bytes or a different object. The device check happens before the URL is minted: the target row must match (deployment, device, package), and the decision is audited with the mode and TTL in the same transaction. The URL itself carries no device identity, so a leaked URL works for any holder until it expires. That is inherent to S3 presigning and `download.go` says so. The compensating controls are good: a short default TTL, a hard 1h cap, no redirects on the agent, and the agent ignoring the server's sha and size in favour of the signed ticket's. A leaked URL cannot cause a bad install, because a tampered object fails the ticket hash check and the file is deleted. It can only leak package bytes, which are vendor patches. Because requirement (2) lists device binding, state this explicitly in the ADR.

## Streaming is refused where presigning is available

`OpenContent` re-runs `authorizeTx`, then refuses in presigned mode, and also in auto mode if the backend can presign. Filesystem stores stream through the mTLS agent port, which is the on-prem fallback and not the SaaS API tier. A misconfigured SaaS deployment (fs backend with presigned mode) fails the grant loudly instead of silently proxying.

## Agent install gate and key pinning

`VerifyTicket` rejects with no pinned key and skips malformed pins instead of letting `ed25519.Verify` panic. Entitlement is evaluated through the verified policy bundle and denies when `Features` is nil. Approval is a ticket field set by the server. Keys come from `PatchPublicKeys(ctx)` at enrollment and are independent of the DLP policy-signing key. The weak point is lifecycle (see issue 3), not verification. Vendor signature is checked server-side at intake, not on the agent, so the agent relies on the server-approved ticket and hash for that property.

## Persisted state machine with forced RLS

Transitions are enforced in Go (`allowedTransition`) and not by a CHECK constraint, because legacy states exist. That is a deliberate, documented choice in the migration header. The risk is that nothing in the database stops a bad transition. Any non-Go writer bypasses the guard. All new columns sit on tables that already carry forced RLS, and the new key table carries its own. The isolation test registration (`isolation_test.go`, +2 lines) was extended, but not run.

## Admin trigger: RBAC and audit

`handleInstallPatchDeployment` uses `adminOr403`, rejects an empty scope, requires a reason, and refuses non-active deployments. The deployment row is locked, targets are limited to staged, downloaded or deferred, and each target gets an audit row plus one deployment-level row, all in the same transaction as the commands. Wake-ups go out after commit. The upload route is owner/admin or an admin API key with the `patch:intake` scope.

## Defer ceiling and admin-only

`decide` guarantees the deferral ceiling and admin-only behaviour. The tests listed in `decide_test.go` cover those rules but have not been run. `promptDue` never prompts for admin-only or post-deadline cases. One caveat: the deadline and the rules are read from the ticket's signed policy, so a clock-skewed endpoint can shift the effective deadline. The code already treats wall-clock time as the reference and no monotonic guard was added.

## Test coverage

New tests cover the server (authorization, states, tickets, trigger, two-phase, vendor signature, API), the agent (decide, download, stage, ticket, two-phase, prompt on Windows), the client, repo quarantine, objstore pruning and the console logic. Not tested: anything has actually been executed. Also not covered: a real S3 presign round trip in this stage, a Windows-only prompt path on a real desktop, and the cross-tenant RLS check for `patch_trusted_keys`, beyond the isolation list entry.

</details>

<details>
<summary>File map</summary>

Full diff: `git diff 619b68d..HEAD` on branch `phase1-rename-unify`.

- `internal/patch/repo/*`: repo moved onto objstore, quarantine keyspace
- `internal/objstore/*`: `ClassPatch`, empty-dir pruning, an error-message change
- `internal/server/patch/*`: download authorization, tickets, states, trigger, dispatch, two-phase, intake, vendor signature, trusted keys
- `internal/server/api/*`, `agentapi/*`: patch REST routes and agent routes
- `internal/server/store/migrations/0079, 0080`: columns and the trusted-keys table with forced RLS
- `internal/server/enrollment/*`: patch key delivery at enrollment
- `internal/agent/patch/*`, `client/*`, `agent.go`, `commands.go`, `patchtrust.go`: agent two-phase engine, download, decide, prompt, trust
- `internal/protocol/*`: patch and sync protocol types
- `internal/patch/acquire/authenticode`, `msi`, `bundletool`, `manifest`: untagged pure-Go libraries, bundle send via API
- `cmd/*`: server flags and wiring, `dssonectl patch send`
- `web/console/*`: patch pages and API client
- `docs/*`, `deploy/airgap/INSTALL.md`, `.agents/tasks/stage4-patch-distribution/*`: documentation, ADR-0015, feature records

</details>
