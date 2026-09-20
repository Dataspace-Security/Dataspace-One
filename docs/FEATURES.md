# Features: the one-stop-DLP catalogue

The index of every capability across every pillar of a genuinely one-stop, end-to-end DLP
and data-security platform — not only endpoint DLP, but AI-native controls, fleet
visibility, device management, and production readiness. Each pillar has its own detailed
file in [`docs/features/`](features/): what's shipped and where it lives, what's partial
and exactly what's missing, what's not started and what it would take. This file is the
table of contents.

Thirteen pillars today. The count is not fixed — a pillar gets added the same way an item
does: when it names a real, distinct piece of the product, it gets its own file.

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
| 1 | [Detection & classification engine](features/01-detection-classification.md) | 6 | 2 | 2 |
| 2 | [Data channels](features/02-data-channels.md) | 5 | 0 | 8 |
| 3 | [AI-native DLP](features/03-ai-native-dlp.md) | 2 | 0 | 15 |
| 4 | [Policy & enforcement](features/04-policy-enforcement.md) | 5 | 4 | 2 |
| 5 | [Incident response & risk](features/05-incident-response-risk.md) | 3 | 0 | 4 |
| 6 | [Fleet visibility & endpoint security](features/06-fleet-visibility.md) — **next up** | 0 | 0 | 5 |
| 7 | [Device management (MDM/UEM)](features/07-device-management-mdm-uem.md) | 0 | 0 | 3 |
| 8 | [Vulnerability & patch management](features/08-vulnerability-patch-management.md) | 0 | 0 | 3 |
| 9 | [Compliance & governance](features/09-compliance-governance.md) | 4 | 0 | 6 |
| 10 | [Identity, access & administration](features/10-identity-access-administration.md) | 2 | 1 | 3 |
| 11 | [Platform & deployment](features/11-platform-deployment.md) | 5 | 1 | 2 |
| 12 | [Integrations](features/12-integrations.md) | 1 | 0 | 3 |
| 13 | [Production readiness & operations](features/13-production-readiness-operations.md) | 0 | 1 | 6 |
| | **Total** | **33** | **9** | **62** |

Pillars are ordered the way [docs/ROADMAP.md](ROADMAP.md)'s own build order reasons about
risk and sellability — the earliest pillars are the ones a customer already runs in
production today.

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
- Building a vulnerability scanner rather than, eventually, integrating with one — pillar 8
  is the one pillar where "integrate instead of build" is a genuinely live open question,
  not yet decided either way

## How to use this

Pick one `[ ]` item from any pillar's file, or one whole pillar. Say so, and implementation
starts against that line — with the same standard the rest of this repository holds itself
to: tested end to end, honestly scoped, and never claiming a wider effect than the code
actually has. Each pillar file, and this index's counts, is updated in the same commit
that changes an item's status, the same way [docs/ROADMAP.md](ROADMAP.md) already is.
