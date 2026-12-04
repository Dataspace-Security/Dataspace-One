# Support, SLA, and incident communication

This document is the SaaS operational commitment for Dataspace DLP / DSS ONE.
It is not a contract substitute: commercial terms in an order form override
numbers here when they differ. The private (customer-hosted) edition inherits
the same severity language; response times there are whatever the customer's
own operations team staffs — this product does not run their pager.

Vulnerability reports use a separate channel and timeline; see
[SECURITY.md](../SECURITY.md). Do not open a public issue for a suspected
vulnerability.

## Support tiers

| Tier | Who | How to reach | Hours |
| --- | --- | --- | --- |
| Community | Pre-alpha / trial workspaces | GitHub Discussions or the issue tracker for non-security questions | Best effort |
| Standard | Paying SaaS workspaces | The support address named on the workspace invoice / order form | Business days, 09:00–18:00 IST |
| Priority | Workspaces whose order form names Priority | Same channel, Priority queue | Extended hours as named on the order form |

There is no in-product ticket system today. A support request is an email (or
the channel the order form names) that carries the workspace slug, the
affected surface (console, agent, API), and enough detail to reproduce.

## Severity and response targets (SaaS)

Severity is about customer impact, not about how interesting the bug is.

| Severity | Meaning | First response target (Standard) | First response target (Priority) |
| --- | --- | --- | --- |
| Sev-1 | SaaS control plane unreachable for all or most tenants, or a confirmed tenant-isolation break in production | 4 business hours | 1 hour |
| Sev-2 | A major feature unusable for one or more paying tenants with no practical workaround (ingest stuck, console sign-in broken, policy push failing fleet-wide) | 1 business day | 4 business hours |
| Sev-3 | Degraded behaviour or a workaround exists (one channel mis-classifying, a single SIEM destination failing, a console page error) | 3 business days | 1 business day |
| Sev-4 | Question, cosmetic defect, or feature request | Best effort | 5 business days |

"First response" means a human acknowledgement that the report was received and
triaged, not a fix. Fix timelines depend on root cause; Sev-1 isolation breaks
follow the coordinated-disclosure window in [SECURITY.md](../SECURITY.md) when
the finding is a vulnerability rather than an outage.

Trial and Community workspaces are best effort for every severity. A
tenant-isolation report is still treated as Sev-1 regardless of plan.

## Incident communication (platform outages)

Platform incidents — things that affect the hosted service rather than one
customer's configuration — are communicated on the public status page, not by
email blast (email subscriptions are not built yet).

1. **Detect.** Live component probes on `GET /api/v1/status` (`internal/server/status`),
   cached briefly, plus operator observation.
2. **Declare.** An operator with the status-admin token opens an incident
   (`POST /api/v1/status/incidents`) and posts updates as the investigation
   moves. The console shows the same page at `/status` without sign-in.
3. **Resolve.** The incident is marked resolved when the service is healthy
   again.
4. **Postmortem.** After resolve, `POST /api/v1/status/incidents/{id}/postmortem`
   records what happened and what changed (migration `0391_status_postmortem.sql`).
   The public status page shows that text under the incident. A postmortem is
   an operational record; it does not by itself meet a Sev-1 customer
   response target above.

Customer-tenant DLP incidents (an analyst's case on `/incidents`) use the
in-product case SLA timers and breach email — a different surface from this
platform-status process. See incident response hours and case management in
[features/05-incident-response-risk.md](features/05-incident-response-risk.md).

## What this does not cover

- Independent third-party penetration tests or audits (still outstanding; see
  [features/09-compliance-governance.md](features/09-compliance-governance.md)).
- Customer-hosted private edition uptime (the customer's operations own that).
- Bug bounty payouts (there is no program yet).
