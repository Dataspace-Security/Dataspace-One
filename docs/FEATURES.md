# Features: the one-stop-DLP catalogue

The index of every capability across every pillar of a genuinely one-stop, end-to-end DLP
and data-security platform — not only endpoint DLP, but AI-native controls, fleet
visibility, device management, and production readiness. Each pillar has its own detailed
file in [`docs/features/`](features/): what's shipped and where it lives, what's partial
and exactly what's missing, what's not started and what it would take. This file is the
table of contents.

Thirteen pillars today, across three modules on one platform: Endpoint (the agent,
inventory and device control), DLP, and the Patcher (pillar 8). The count is not
fixed — a pillar gets added the same way an item does: when it names a real,
distinct piece of the product, it gets its own file. The module split and the
delivery queue are [ENTERPRISE_PLATFORM.md](ENTERPRISE_PLATFORM.md).

Status per item, used consistently across every file in `docs/features/`:

- `[x]` **Shipped.** Real code, tested, in `main` or on this branch.
- `[~]` **Partial.** Declared in the model (a field, a channel, a verdict) but not fully
  wired to a behaviour, or wired on one path and not others. Where this repository has
  learned anything the hard way, it is that `[~]` left undocumented is how a feature that
  compiles and signs and ships and cannot fire gets believed in.
- `[ ]` **Not started.**

## Pillars

| # | Pillar | Shipped | Partial | Not started |
| --- | --- | --- | --- | --- |
| 1 | [Detection & classification engine](features/01-detection-classification.md) | 7 | 3 | 1 |
| 2 | [Data channels](features/02-data-channels.md) | 6 | 0 | 7 |
| 3 | [AI-native DLP](features/03-ai-native-dlp.md) | 2 | 1 | 14 |
| 4 | [Policy & enforcement](features/04-policy-enforcement.md) | 10 | 1 | 1 |
| 5 | [Incident response & risk](features/05-incident-response-risk.md) | 5 | 1 | 1 |
| 6 | [Fleet visibility & endpoint security](features/06-fleet-visibility.md) | 3 | 0 | 2 |
| 7 | [Device management (MDM/UEM)](features/07-device-management-mdm-uem.md) | 0 | 0 | 3 |
| 8 | [Vulnerability & patch management](features/08-vulnerability-patch-management.md) | 4 | 1 | 2 |
| 9 | [Compliance & governance](features/09-compliance-governance.md) | 9 | 1 | 1 |
| 10 | [Identity, access & administration](features/10-identity-access-administration.md) | 7 | 1 | 1 |
| 11 | [Platform & deployment](features/11-platform-deployment.md) | 6 | 2 | 2 |
| 12 | [Integrations](features/12-integrations.md) | 1 | 0 | 3 |
| 13 | [Production readiness & operations](features/13-production-readiness-operations.md) | 0 | 5 | 2 |
| | **Total** | **60** | **16** | **40** |

Pillars are ordered the way [docs/ROADMAP.md](ROADMAP.md)'s own build order reasons about
risk and sellability — the earliest pillars are the ones a customer already runs in
production today.

## Stage 5 additions (UNVERIFIED)

Written on a host with no Go toolchain; nothing below was compiled, run or tested, so none
of it is counted as `[x]` in the table above. Status per
[ENTERPRISE_SAAS_PLAN.md](ENTERPRISE_SAAS_PLAN.md) Stage 5.

- `[~]` Linux user-mode enforcement via fanotify, per-policy fail-closed at budget expiry
  (pillar 4) -- [ENFORCEMENT_LINUX.md](ENFORCEMENT_LINUX.md)
- `[ ]` Windows minifilter/WFP and macOS Endpoint Security shims (pillar 4) -- scaffolding
  only, blocked on signing and entitlement -- [ENFORCEMENT_SHIMS.md](ENFORCEMENT_SHIMS.md)
- `[~]` SCIM Groups, deny-by-default RBAC with custom roles, two-person change approvals,
  time-boxed break-glass elevation (pillar 10) -- [runbooks/break-glass.md](runbooks/break-glass.md)
- `[~]` Resilience preflight, public status page, PITR/HA docs, restore drill (pillar 13) --
  [runbooks/disaster-recovery.md](runbooks/disaster-recovery.md),
  [runbooks/restore-drill.md](runbooks/restore-drill.md)
- `[~]` Patch signing key rotation, bounded presigned download grants (pillar 8) --
  [runbooks/patch-key-rotation.md](runbooks/patch-key-rotation.md)
- `[ ]` Real-hardware validation -- plan written, never executed --
  [validation/README.md](validation/README.md)

## Deliberately out of scope, restated

These are product-boundary decisions, not gaps waiting to be filled — see
[docs/ARCHITECTURE.md](ARCHITECTURE.md) for the full reasoning on each:

- Network DLP / inline proxy / CASB as a standalone product surface (the AI-egress-proxy
  work in pillar 3 is the one exception already planned, and it is scoped to AI traffic
  first)
- Server-side DSPM in databases and object storage
- Email gateway (MTA-level) integration
- Native mobile endpoint agents
- Building an MDM/UEM rather than integrating with one (pillar 7)
- Building a vulnerability scanner rather than, eventually, integrating with one — in
  pillar 8, patch *deployment* is now built (the Patcher product, UNVERIFIED on real
  infrastructure), but CVE-feed vulnerability visibility is still an "integrate instead of
  build" question, not yet decided either way

The enterprise target — DLP plus the full patch lifecycle, the reliability rules, and what is already in the product versus still a backlog — is [ENTERPRISE_PLATFORM.md](ENTERPRISE_PLATFORM.md). That file is the requirements catalogue. It does not change the counts above. A line there is shipped only when a pillar file marks it `[x]`.

## How to use this

Pick one `[ ]` item from any pillar's file, or one whole pillar. Say so, and implementation
starts against that line — with the same standard the rest of this repository holds itself
to: tested end to end, honestly scoped, and never claiming a wider effect than the code
actually has. Each pillar file, and this index's counts, is updated in the same commit
that changes an item's status, the same way [docs/ROADMAP.md](ROADMAP.md) already is.
