# Integrations

Where this product hands off to, or reads context from, the rest of a customer's stack.
The smallest pillar in the catalogue today, and one where almost everything not yet built
is a connector rather than a new subsystem.

## Status

| Status | Items |
| --- | --- |
| Shipped | 1 |
| Not started | 3 |

## Shipped

### SIEM forwarding
`internal/server/siem`. CEF and syslog, signed webhooks, with an SSRF guard: the dialer's
`Control` hook checks the resolved address after DNS resolution (not just the hostname
before it, which a DNS-rebinding attack would bypass), refuses redirects, unwraps
IPv4-mapped addresses, and refuses CGNAT/reserved ranges. A drain uses a leased cursor with
a TTL so two replicas draining the same destination never double-deliver, consistent with
the stateless-replica discipline in
[11-platform-deployment.md](11-platform-deployment.md).

## Not started

### Ticketing (Jira, ServiceNow)
No code. The action a SOAR playbook
([05-incident-response-risk.md](05-incident-response-risk.md)) would need, and a standalone
capability on its own — an analyst hitting "create ticket" from an incident today has
nowhere for that to go.

### HR/IAM feed
Okta, Entra, Workday. Covered in
[10-identity-access-administration.md](10-identity-access-administration.md), where it
belongs as an identity-context integration; listed here too since it is, structurally, the
same kind of external connector as everything else in this pillar.

### Label interop with Purview/Workspace
Covered in [01-detection-classification.md](01-detection-classification.md). Reading and
writing a customer's existing sensitivity labels rather than this product inventing a
parallel taxonomy.

## Related pillars

- [05-incident-response-risk.md](05-incident-response-risk.md) — SOAR playbooks, the
  primary consumer of a ticketing integration
- [10-identity-access-administration.md](10-identity-access-administration.md) — the
  HR/IAM feed's actual home
- [01-detection-classification.md](01-detection-classification.md) — label interop's
  actual home
