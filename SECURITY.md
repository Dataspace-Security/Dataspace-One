# Security policy

Dataspace DLP is pre-alpha (see [README.md](README.md)) and not yet processing production
customer data. That does not lower the bar for how a report is handled — it means a report
today reaches the code before a bank's data does.

## Supported versions

There is no tagged release yet. Reports are accepted against `main` and any branch open as
a pull request; the fix lands there rather than being backported to an older line, since
none exists.

## Reporting a vulnerability

Report privately through GitHub's built-in advisory flow: this repository's **Security**
tab → **Report a vulnerability**. That opens a private draft advisory visible only to the
maintainers and you, not a public issue — do not open a public GitHub issue for a
suspected vulnerability, since that discloses it to everyone before there is a fix.

Include what you'd want if you were debugging someone else's report: the affected
component or endpoint, the class of issue (auth bypass, injection, tenant-isolation
break, key handling, and so on), reproduction steps or a proof of concept, and the
version or commit you tested against.

A tenant-isolation break — one tenant able to read, write, or infer another's data — is
the single class of bug this codebase treats as most severe; see
`internal/server/store/isolation_test.go` for what "isolated" is already asserted to mean,
and report a way to defeat any of those assertions as critical regardless of how it is
reached.

The threats this platform is designed against, the mitigation in code for each and the
risks accepted on purpose are in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md). A report
that defeats a listed mitigation, or shows a "residual" risk is worse than stated there,
is in scope.

## What to expect

An acknowledgement within 5 business days, and a target of 90 days to a fix or a mitigation
before any public disclosure — coordinated disclosure, not silence: if a fix takes longer,
the plan and the timeline get discussed with you, not just extended unilaterally. Credit in
the advisory and the fixing commit, unless you'd rather stay anonymous.

A confirmed tenant-isolation break that is already live in production is also treated as
Sev-1 under the SaaS support severity table in [docs/SUPPORT.md](docs/SUPPORT.md), so the
ops response and the disclosure clock run together rather than as two unrelated queues.

Platform outages (the hosted service down for many tenants) are communicated on the public
status page (`/status`, `GET /api/v1/status`) and closed with a postmortem — that process
is documented in SUPPORT.md and is separate from this vulnerability channel. Do not use
the status-admin token path to report a security finding.

## What this is not, yet

There is no independently-run penetration test or third-party audit behind this project
today, and no bug-bounty program. Both are real gaps this project is honest about (see
[docs/features/09-compliance-governance.md](docs/features/09-compliance-governance.md) for
the audit half, and
[docs/features/13-production-readiness-operations.md](docs/features/13-production-readiness-operations.md)
for the disclosure process this file implements), not implied by this document's existence.
What this document commits to is a real, private, monitored channel and a real response —
not a claim that the code has already been through an independent audit.
