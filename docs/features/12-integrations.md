# Integrations

Where this product hands off to, or reads context from, the rest of a customer's stack.
The smallest pillar in the catalogue today, and one where almost everything not yet built
is a connector rather than a new subsystem.

## Status

| Status | Items |
| --- | --- |
| Shipped | 3 |
| Partial | 1 |
| Not started | 2 |

## Shipped

### SIEM forwarding
`internal/server/siem`. CEF and syslog, signed webhooks, with an SSRF guard: the dialer's
`Control` hook checks the resolved address after DNS resolution (not just the hostname
before it, which a DNS-rebinding attack would bypass), refuses redirects, unwraps
IPv4-mapped addresses, and refuses CGNAT/reserved ranges. A drain uses a leased cursor with
a TTL so two replicas draining the same destination never double-deliver, consistent with
the stateless-replica discipline in
[11-platform-deployment.md](11-platform-deployment.md). A failed send does not move
the cursor, so the next pass retries the batch. LogScale HEC is the same event
post as Splunk HEC, at `/api/v1/ingest/hec`, with the ingest token as a bearer
token.

### Container registry and Kubernetes, read-only
Settings → Container images stores one connection, a registry or a Kubernetes
API. A read uses the registry catalogue (`/v2/_catalog`) or the pod list
(`/api/v1/pods`) and keeps image names, at most 100. The address the operator
types is the host. The path is fixed, so the saved connection cannot be aimed
at pod exec, attach, or an SSH URL. The token is sealed and is not returned
to the page. A failed read leaves the previous names in place. The agent
does not SSH into nodes, and this is not a package install.

### Managed databases and managed Kubernetes
Settings → Cloud stores one connection. A read uses `/v1/managed-databases`
or `/v1/managed-clusters` and keeps names, at most 100. The path is fixed.
A virtual machine is patched by the same agent that runs on that machine.
This read does not install a package, and it does not open a shell.

## Partial

### Ticketing (Jira, ServiceNow)
Not a Jira or ServiceNow client — this product holds no real account against either
vendor's API to run one against during development, and claiming a backend before running
it against the real service is exactly the half-support
[11-platform-deployment.md](11-platform-deployment.md)'s KMS-backend entry already declines
for the same reason. `internal/server/ticketing` (`internal/server/store/ticketing.go`,
`internal/server/api/ticketing.go`, the console's Ticketing page) is instead a generic,
signed outbound webhook — the one shape every ticketing system already exposes, whether
that is Jira's own automation webhook trigger, a ServiceNow Flow Designer inbound webhook,
or middleware (Zapier, Tines, n8n) in front of either.

Reuses `internal/server/siem`'s `Reach` SSRF guard directly rather than a second copy of
the same address-policy logic — a ticketing webhook is attacker-controlled tenant input to
our own infrastructure in the multi-tenant service and legitimately private in the
customer-hosted edition, exactly the same shape of risk SIEM forwarding's own destination
already carries. An admin configures one or more named destinations
(`GET`/`PUT`/`DELETE /api/v1/ticketing`); an analyst files a ticket from an incident's own
page (`POST /api/v1/incidents/{id}/ticket`, gated the same as a live device query --
`investigatorOr403`, since filing a ticket is triage work, not fleet configuration). What
is sent: the incident's severity, status, risk score, channel, event count, a one-line
summary, and who requested it -- never match evidence. Deliberately does not attempt to
parse a ticket ID or URL out of the response: the response shape is whatever the
receiver's own automation chooses to send back, and guessing at one vendor's shape would be
the same overclaim building a vendor-specific client without a real account to test it
against would be. Success is "the destination accepted the delivery," nothing more.

Live-verified against a real running server, real Postgres, and a real browser session
(not only the unit and API-layer suites, both of which also pass): signed in with a dev
token, configured a destination through the console, and triggered delivery from a seeded
incident. A plaintext destination was correctly refused by the console form under the
multi-tenant SSRF policy; an `https://` destination to a name that does not resolve
produced a real failed delivery, and the console correctly surfaced the exact error inline
on the incident and flipped the destination's health to "Failing" with that same message —
proving the whole path (API → `ticketing.CreateTicket` → a real `net/http` round trip →
`RecordTicketingFailure` → the console reading it back) is wired end to end, not mocked
anywhere in the chain. Actual successful delivery -- the same path with a reachable
receiver -- is what `TestCreateTicketDeliversToTheSoleEnabledDestination`
(`internal/server/api/ticketing_test.go`) and the `internal/server/ticketing` package's own
signed-delivery tests already prove against a real local HTTP server.

A destination can also opt into `auto_file_ticket`: the moment an incident breaches its
SLA, or its risk score crosses a tenant-configured number, the maintenance sweep files a
ticket to it on its own, no analyst click required --
[05-incident-response-risk.md](05-incident-response-risk.md)'s own SOAR-playbooks entry has
the detail on both triggers, since they and the rest of that gap live there, not here.

Still `[~]`, not `[x]`: no console UI or API path recognises the fixed rules a real
ticketing system might enforce (required fields, custom workflows) — a receiver rejects
those on its own side, and this product has no way to know about them in advance. Beyond
these two triggers, there is still no general rules-on-incidents engine
([05-incident-response-risk.md](05-incident-response-risk.md)'s own gap).

With more than one enabled destination (native or webhook), the server will not guess
which one a bare "Create ticket" meant, so the incident preview shows a destination picker
beside the button and sends the choice as `destination`. Native ServiceNow and Jira
destinations have a **Test connection** button on the Ticketing page
(`POST /api/v1/ticketing/{name}/test`, admins, audited `ticketing.test`): one authenticated
read with the stored credential -- ServiceNow's incident table (`sysparm_limit=1`), Jira's
configured project -- that creates nothing and leaves the destination's health and ticket
count alone. A webhook destination is refused there, since its only test would be a ticket.

## Not started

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
