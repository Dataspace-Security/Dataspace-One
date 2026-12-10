# Integrations

Where this product hands off to, or reads context from, the rest of your stack: SIEMs in
both directions, ticketing, EDR, hypervisors, monitoring, directories and MDM, machine API
clients and event streams. Every connection has a test button, a health record, audited
configuration changes (behind the integration-change two-person gate where the workspace
turns it on), sealed secrets, and outbound traffic through one address guard (`siem.Reach`)
that refuses the server's own network, redirects and DNS-rebinding tricks.

**Verification.** Unless a section says otherwise, each vendor client is tested against a
fake of that vendor's documented API, not a live tenant. Expect the first connection to
your own tenant to be the real test.

## Status

| Status | Items |
| --- | --- |
| Shipped | 11 |
| Partial | 2 |
| Not started | 0 |

## Shipped

### `[x]` SIEM forwarding (outbound)
Destinations: Splunk HEC, CrowdStrike LogScale (HEC), Microsoft Sentinel, Elastic Security
(Elasticsearch bulk API into `logs-dssone.events-default`, ECS fields), IBM QRadar (LEEF 2.0
over TCP or TLS syslog), Wazuh (one syslog line with a flat JSON body; decoder and rules in
`deploy/wazuh`), CEF or JSON over syslog (TCP or TLS), and a signed webhook. Delivery uses a
leased cursor per destination, so two replicas never double-deliver, and a failed send does
not move the cursor. Events carry the full envelope, including the correlation id and
severity. See [deploy/sentinel.md](../deploy/sentinel.md) and the runbook
[runbooks/siem-failing.md](../runbooks/siem-failing.md).

### `[x]` SIEM inbound
A SIEM or SOAR posts back to `POST /api/v1/siem-inbound/{name}` with an API key that has
only the `siem:inbound` scope. Four message types: an analyst's status, assignment or
comment applied to the DSS One incident; a SIEM alert opened as an incident (deduplicated on
the SIEM's own id); isolate or release a device (under the same switch and limits as the
console); and indicators (file hashes into app control, domains into a destination list for
policies to block). Every act is checked against the key's role and audited with the SIEM's
name.

### `[x]` Ticketing
Native ServiceNow, Jira, Freshservice (API v2) and Zendesk (Support API v2), and a signed
outbound webhook for anything else (Jira automation, ServiceNow Flow Designer, Zapier, Tines,
n8n). An analyst creates a ticket from an incident; a destination can also file one on its
own when an incident breaches its SLA or crosses a risk score. Native destinations store
the ticket key, poll its status back (with your choice of what an external resolve does),
close it when the incident is resolved, and have **Test connection**, which reads and creates
nothing. What is sent: severity, status, risk score, channel, event count, a summary and who
asked; never match evidence.

### `[x]` EDR: Defender for Endpoint, CrowdStrike Falcon, SentinelOne
Read on a schedule: machines or hosts, risk score and open alerts or threats, matched to
enrolled devices by serial, then MAC address, then host name. A device's EDR risk adds 5,
10 or 15 points (medium, high, critical) to an event's risk score and is shown on the device.
**Containment** (Defender isolate, Falcon contain, SentinelOne disconnect) is off per
connection until you turn it on, and every request is a change approval decided by a second
person holding `device.isolate`. There is no direct mode.

### `[x]` Hypervisors and inventory
VMware vCenter (hosts, VMs per host, BIOS serial, MAC addresses, guest identity, VMware
Tools), Proxmox VE (nodes, VMs and containers), and Hyper-V (read by the agent on the host).
Used to match virtual machines to enrolled devices and for infrastructure patching
([19-servers-infrastructure-patching.md](19-servers-infrastructure-patching.md)).

### `[x]` Zabbix monitoring
Push DSS One health items every five minutes with the Zabbix sender protocol, or let Zabbix
pull `GET /api/v1/monitoring/zabbix` with an HTTP agent item. Templates in
`deploy/monitoring/zabbix`.

### `[x]` OAuth 2.0 client credentials
Register a client for a machine integration; `POST /api/v1/oauth/token` issues a 1 to 60
minute token with the same scopes as an API key (admin-level clients wait for a second
person, as admin-level keys do). Rotation with up to 24 hours' overlap; revocation ends live
tokens; everything audited.

### `[x]` Event streams
A durable feed of events, incident changes (status, severity, assignee) and audit entries,
per consumer with its own cursor. Pull it as Server-Sent Events or JSON pages with
acknowledgements, or have it pushed as signed HTTPS batches with back-off. At-least-once:
the cursor moves only on an acknowledgement or a 2xx. Needs the `stream:read` scope; seven
days of retention.

### `[x]` Outbound webhooks and notifications
Signed webhooks for events you choose ([14-webhooks.md](14-webhooks.md)), and notification
routes to email, Slack, Microsoft Teams and PagerDuty
([14-notifications.md](14-notifications.md)).

### `[x]` Directory, MDM and discovery sources
SCIM users and groups, LDAP/AD sign-in ([23-identity-directory-org.md](23-identity-directory-org.md)),
Intune and Jamf posture read (no enrol, lock or wipe:
[07-device-management-mdm-uem.md](07-device-management-mdm-uem.md)), SCCM's administration
service and DHCP lease imports for coverage, and the cloud and database connectors
([15-cloud-database-connectors.md](15-cloud-database-connectors.md)).

### `[x]` Integration health on one page
Every connected integration (SIEM, ticketing, notification routes, webhooks, MDM and the
read connectors, discovery sources, LDAP sign-in, event streams, scheduled reports) with its
last success and last failure. Circuit breakers protect the server from a failing
destination; the platform operator sees every open breaker.

## Partial

### `[~]` Not built in these connectors
QRadar's offense API and Wazuh's API (inbound) are not read. Release from EDR isolation is
API-only (no console button). There is no Kafka producer for event streams (no Kafka client
in the build): use SSE, pages or HTTPS push.

### `[~]` Label interop with Purview and Google Workspace
The mapping from a vendor label id to a DSS One label is shipped
(`/api/v1/labels/vendor-maps`), and cloud connectors can apply Purview and Drive labels to
a finding. Reading labels from those services on ingest is not built.

## Where in the console

- **Settings › Integrations › SIEM** (`/siem`), **Ticketing** (`/ticketing`),
  **Notifications** (`/notifications`), **API & developers** (`/developers`, keys,
  service accounts, webhooks).
- **Settings › Integrations › Connected tools** (`/integrations/tools`): EDR, vCenter,
  Proxmox, Hyper-V, Zabbix, and every integration's health.
- **Settings › Integration health** (`/settings/integrations`): health, OAuth clients and
  event streams.

## API

`GET/PUT /api/v1/siem`, `POST /api/v1/siem/{name}/test`, `GET /api/v1/siem/delivery`,
`POST /api/v1/siem-inbound/{name}`; `/api/v1/ticketing`; `/api/v1/integrations/tools`
(`test`, `sync`, `assets`, `actions`), `GET /api/v1/devices/{id}/integrations`;
`GET /api/v1/monitoring/zabbix`; `/api/v1/oauth/clients` (`rotate`, `revoke`),
`POST /api/v1/oauth/token`; `/api/v1/stream/consumers` (`events`, `sse`, `ack`, `enabled`);
`GET /api/v1/integrations/health`.

## Related

- [24-self-hosting.md](24-self-hosting.md)
- [INTEGRATION_MAP.md](../INTEGRATION_MAP.md)
