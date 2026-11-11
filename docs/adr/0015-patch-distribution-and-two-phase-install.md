# ADR-0015: Patch distribution on the object store, with a two-phase install

**Status:** accepted · **Date:** 2026-11-08

**UNVERIFIED:** everything described here was written and reviewed by reading only. No Go
or Node toolchain, `make` or Docker was available when it was built, so none of it has been
compiled, tested, migrated or run, and nothing has run on a real Windows host.

## Context

[ADR-0010](0010-patch-domain-on-postgres-rls.md) folded the patch control plane into
`dssone-server`, but content sat in a local directory (`-patch-repo-dir`), nothing
dispatched work to devices, and the agent refused every install. The Enterprise SaaS plan
(Stage 4) needs the same agent to pre-download a patch, hold it, and install on a trigger,
in both the hosted and the on-premises editions.

## Decision

- **The repository is the Stage 3 object store, with per-tenant keys.** Content is
  `tenants/<tenant>/patch/<sha[:2]>/<sha256>` through `objstore.TenantStore`
  ([ADR-0014](0014-storage-tiering-and-log-lake.md)), so there is no second storage
  abstraction and one tenant cannot name another's key. Content is immutable and
  re-hashed on publish. `-patch-repo-dir` stays as the on-premises fallback when no object
  store is configured, so the patch plane is enabled by an object store or that directory,
  plus a sealer.
- **Presigned download where the store can presign, a stream over agent mTLS where it
  cannot.** Hosted deployments should not carry multi-hundred-megabyte installers through
  the API tier; the local `fs` store cannot presign, so on-premises streams. Mode is
  `DLP_PATCH_DOWNLOAD_MODE` (`auto|presigned|stream`); `presigned` on `fs` fails rather than
  silently streaming. Every grant is authorized (target exists, deployment active, package
  approved) and audited, and sha and size come from the catalog, never the request.
- **A ticket signed by `patch_signing_key`, pinned at enrollment.** The server signs a
  device-bound ticket (package JSON, hash, size, approvals, delivery policy, expiry) with the
  deployment's patch key, not the per-tenant policy key, so patch trust and policy trust
  stay separate. The agent pins the public keys at enrollment and renewal never changes
  them. Install is impossible without a valid ticket; the integrity control for a presigned
  download is the SHA-256 in the signed ticket, not the transport.
- **A two-phase state machine, persisted.** `pending → assigned → downloading → staged →
  installing → installed | failed | pending_reboot`, with `staged ↔ deferred`. Columns live
  on `patch_targets` (migration 0079, no new table so forced RLS is inherited). There is
  no CHECK on `state` because legacy values exist; `allowedTransition` in Go is the
  authority. A device cannot skip a state, and stale or illegal reports are rejected and
  returned to the agent.
- **Delivery policy is per deployment.** `admin_only`, `bandwidth_kbps`,
  `defer_step_minutes` and the existing deadline, window and reboot policy. An install
  that users may defer must have a deadline, so a deferral cannot last forever. The server
  enforces it: a deferral is refused on admin-only deployments, without a deadline, after
  the deadline, or past it, and is clamped to one defer step. A tenant-wide defaults table
  is deferred.
- **The end-user prompt is `WTSSendMessageW` on Windows, a stub elsewhere.** The agent
  service shows a Yes/No dialog in the active console session, so no user-session helper or
  `CreateProcessAsUser` is needed. No answer is never consent to install. macOS and Linux
  have no prompt; the admin trigger and the deadline auto-install still work there. An
  administrator can also install staged devices now (`POST
  /api/v1/patch/deployments/{id}/install`, owner/admin, reason required, staged or deferred
  devices only, audited on the tenant chain).
- **Staged files are hash-checked, not encrypted.** The staging directory is created with
  the agent's secure state directory (SYSTEM and Administrators on Windows) and the payload
  is re-hashed against the ticket immediately before install. Encryption at rest adds key
  management for a file that is a public vendor installer; it is deferred.
- **Vendor signature is verified at intake, and the manifest's claim is never stored.**
  The upload path (`POST /api/v1/patch/bundles`) checks Authenticode for EXE against system
  roots plus an optional pinned PEM, and records the result on the package.
- **Dispatch is replica-safe.** A dispatcher turns pending targets into `update` commands
  under a Postgres advisory lock, writing the command row in the same transaction as the
  `assigned` state, so there is no revert path.

### Presigned URL limits

A presigned URL is a bearer capability for its lifetime. Whoever holds the URL can fetch
that one object until it expires. It is not single-use, and it is not bound to a device at
the URL layer, because S3 presigning can bind neither. Compensating controls:

- a 5 minute default lifetime and a 15 minute cap (`DLP_PATCH_PRESIGN_TTL`, 30s to 15m);
- a per-target grant ceiling: one assignment may be granted at most 6 presigned URLs
  (`patch_targets.grants_issued`, migration 0086) until an administrator re-dispatches it;
  stream grants carry no URL and are not counted;
- an audited grant (`patch.download_granted`) that records the device, the mode, the TTL
  and the client address the request came from (the mTLS peer address, so behind a load
  balancer it is the balancer's address);
- the agent ignores the server's hash and size and checks the download against the signed
  ticket, so a swapped or tampered object installs nothing.

For customers who need device or network binding, add a bucket policy with `aws:SourceIp`
or `aws:SourceVpce` conditions, or serve through CloudFront signed URLs with IP restriction.

## Patch key rotation

The patch signing key can be rotated without re-enrolling devices (migration 0085,
`-rotate-patch-key`, `docs/runbooks/patch-key-rotation.md`). A rotation document is signed
by a key the device already pins and applied strictly in sequence. It chains from a trusted
key, so it cannot recover from theft of the current private key; that case needs
re-enrollment.

## Consequences

- Devices enrolled before this change have no pinned patch key and refuse installs until
  they re-enroll.
- MSIX is checked structurally only and recorded `unverified`; MSI and other formats are
  `unverified`. CRL and OCSP revocation of vendor certificates is not implemented.
- The Linux server image's system roots lack Microsoft code-signing roots, so EXE
  signatures are `invalid` unless `DLP_PATCH_VENDOR_ROOTS_FILE` pins them.
- With an object store configured, the production and airgap manifests enable the patch
  plane when a sealer is present, and store content on the objects volume, leaving the
  `patch-repo` volume unused.
- The needed-patches report (`GET /api/v1/patch/needed`) returns an empty, honest list
  until the needs query is exposed.

## Limitations

Not compiled, not migrated, not run on Windows. Presigned URL generation reuses the Stage 3
SigV4 code, whose vectors are also unverified. Deferred: tenant delivery defaults, a
server-side deadline fallback trigger, macOS/Linux prompts and a tray UI, encrypted
staging, vendor-certificate revocation, the rest of the acquisition zone.
