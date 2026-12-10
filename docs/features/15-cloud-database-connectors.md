# Cloud and database connectors

Finding sensitive data that never touches a laptop: files in Microsoft 365, Google Drive,
Dropbox and Box, and columns in a PostgreSQL database. The connectors read from the
provider's own API on a schedule, inspect the content with the same detection engine the
agent uses, and record what they find. They act **after the fact**: a connector cannot stop
a file being shared, only find it and, if you allow it, undo the sharing.

PRD items 2.7 (cloud and SaaS DLP) and 1.1 (discovery), commit 630520e9, migration 0500.

## Status

| Status | Items |
| --- | --- |
| Shipped | 6 |
| Partial | 2 |
| Not started | 0 |

## Shipped

### `[x]` Microsoft 365: OneDrive and SharePoint
Connects with an Entra ID application (client credentials) through Microsoft Graph. The
first sync lists every drive in scope; later syncs use Graph delta queries, which also
report sharing changes, so a file that becomes public is seen on the next sync without
re-reading every file.

### `[x]` Google Drive
A service account with domain-wide delegation. The first sync lists files; later syncs
read the Drive changes feed. A sync interrupted in the middle of the first listing resumes
where it stopped.

### `[x]` Dropbox Business and Box
Dropbox: team members, then each member's folders with `list_folder` cursors. Box: a JWT
application (its encrypted private key is opened in the server), a folder walk, then the
admin event stream. Both read sharing and permissions and inspect content.

### `[x]` PostgreSQL column sampling
For a configured list of tables, the connector reads a capped number of rows per column,
read-only, and reports which columns hold which kinds of data. Nothing is written to the
database.

### `[x]` What a finding tells you
Each finding records the owner (from the provider's metadata), the exposure (public,
external, internal or private), who it is shared with, a SHA-256 of the content (so the
same file in several places is shown as duplicates) and whether it is stale (not modified
for a number of days you set per connector). Content is read up to a size limit you set
(`max_file_mb`), inspected in memory and never stored. Findings sit beside the agent's
data-at-rest findings, with source "connector".

### `[x]` Remediation, off until you turn it on
Every connector starts **monitor-only**. With its "remediate" switch on, an owner or
administrator can, per finding:

- remove a public link;
- remove external sharing;
- apply a sensitivity label (a Purview label, a Drive label, or a Box classification);
- notify the file's owner.

Each action is confirmed, recorded against the finding and in the audit log. Automatic
actions can be configured per label and exposure (for example, "remove public links on
Restricted files"), and still only run on a connector whose remediate switch is on.

## Partial

### `[~]` Databases other than PostgreSQL
MySQL and SQL Server sampling are not built: the server carries no driver for them.

### `[~]` Verified against live tenants
Every provider client is tested against a fake of that provider's documented API, not a
live Microsoft 365, Google Workspace, Dropbox or Box tenant. Treat the first sync against
your own tenant as the real test, and start in monitor-only.

## How it behaves

- **Credentials** are sealed when saved and are write-only: the console never shows them
  again.
- **Scheduling.** A worker on every console replica takes a lease on a connector before it
  syncs, so two replicas never sync the same one. Connectors are taken in rounds, at most
  one per workspace at a time, so one large tenant does not starve the rest. A sync yields
  after 2,000 files and resumes from the provider's cursor.
- **Rate limits.** A provider's `Retry-After` is honoured: waited out inline up to 15
  seconds, otherwise the connector backs off until then. A failing connector backs off from
  5 minutes up to 6 hours, and shows its last error.
- **Network safety.** Downloads go through the same address guard as SIEM forwarding, so a
  connector cannot be pointed at the server's own network.
- **Leaving scope.** A drive that leaves the connector's scope keeps its findings until the
  connector is removed.

## Where in the console

**Settings › Integrations › Cloud and database connectors** (`/settings/connectors`).
Every role can read the findings, as they read the data map; adding a connector,
syncing it and acting on findings is for owners and administrators. The page carries the
"after the fact" label so nobody reads it as prevention.

Endpoint findings (from the agent's disk scan) are acted on from **Devices › Remediation**
instead; see [21-insider-risk-self-service.md](21-insider-risk-self-service.md).

## API

`GET/POST /api/v1/connectors`, `PUT/DELETE /api/v1/connectors/{id}`,
`POST /api/v1/connectors/{id}/test`, `POST /api/v1/connectors/{id}/sync`,
`GET /api/v1/connectors/findings`, `POST /api/v1/connectors/findings/{id}/actions`,
`GET /api/v1/connectors/{id}/actions`.

## Related

- [01-detection-classification.md](01-detection-classification.md): the detectors a
  connector runs.
- [09-compliance-governance.md](09-compliance-governance.md): findings as compliance
  evidence.
- [12-integrations.md](12-integrations.md): every other integration.
