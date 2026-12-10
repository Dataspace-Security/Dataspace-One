# Reports and insights

Reports answer "where do we stand" for a period, in a form you can send to someone.
Insights answer "what should we do next", with the arithmetic shown. Both read what the
product already records; neither changes what a device enforces.

PRD items 19 (reports) and Part H (intelligence and optimisation); migrations 0526 to 0529
and 0620.

## Status

| Status | Items |
| --- | --- |
| Shipped | 13 |
| Partial | 1 |
| Not started | 0 |

## Reports

### `[x]` Executive reports (six)
Posture, incident trends, patch compliance, vulnerability exposure, department risk (by
device group), and remediation performance.

### `[x]` Operational reports (ten)
Inventory, agent health, deployment status, install failures, missing updates, pending
restarts, DLP violations, open incidents, approval backlog, and SLA breaches.

### `[x]` Periods and comparison
Every report runs for a period and can be compared with the previous period of the same
length, with the change shown on each summary figure.

### `[x]` Custom report builder
Pick a dataset from a fixed list, then columns, typed filters, grouping with totals or
averages, and a chart. Save a report as private, for the whole workspace, or for chosen
roles.

### `[x]` Exports
CSV (cells that a spreadsheet would read as a formula are guarded), Excel (.xlsx) and PDF.

### `[x]` Schedules and shared links
A saved report can be delivered on a schedule. Each file produced is kept and signed. A
report can be shared by a link that expires, can be revoked, and records every use in the
audit log.

### `[x]` Compliance report packs
One signed PDF per framework, on demand or on a schedule, with the history of every pack
produced. Each control lists the live reports and pages that evidence it. See
[09-compliance-governance.md](09-compliance-governance.md).

## Insights

All insights are deterministic statistics (medians, median absolute deviation, a
least-squares line). There is no model and no call to an outside service. Enforcement
reads none of it. The analytics pass runs hourly (behaviour every six hours), not as a
stream.

### `[x]` Fix these first
A weekly patch plan. Known-exploited vulnerabilities due within two weeks come first, then
a priority score that extends the documented patch score with: internet-facing devices
missing the patch (you mark a device internet-facing, or cloud discovery sees a public
address), devices holding restricted data, a rising EPSS score over 30 days, and, as a
deduction, how often that vendor's installs fail in your fleet. Every contribution is
listed, and each item says how to roll it out (internet-facing first, or a pilot ring first
when that vendor's installs often fail).

### `[x]` Behaviour indicators, for review only
Per person and per device: a four-week baseline of when they are active, how much they
move per channel, new destinations and new applications, a comparison with peers (same
department, else same device group; at least five peers) and a sustained change in level.
Each indicator shows its arithmetic. They raise **no incident, no risk score and no
block** (Rule 23); a person reviews them. They need the incident-triage permission and
follow the workspace's pseudonym setting.

### `[x]` Remediation proposals
Rules draft proposals: a known-exploited patch missing on internet-facing devices proposes
an emergency deployment to them first; repeated restricted USB copies under a USB
exception (three in seven days) propose revoking it. Proposals at risk level R3 or R4 are
submitted to the approval engine, and the submitter cannot decide them. Nothing runs from
Insights: a person applies an approved proposal on that action's own page.

### `[x]` Data exposure
An exposure score per finding (sensitivity × how widely readable × external sharing), with
flags for stale (a year unmodified), duplicate (same content elsewhere) and orphaned (the
owner is not in the directory, or is on the leavers list).

### `[x]` Platform health and fleet optimisation
Platform anomalies in 24-hour buckets against the previous fourteen: a site's check-ins
dropping, refused events spiking, one package's installs failing (an operator alert, told
once). Fleet optimisation: groups behind their patch SLA, groups that keep deferring
restarts, sites of ten or more devices without a relay, relays serving over 250 devices,
agents over their CPU or memory budget; a draft becomes a proposal in one click.

### `[x]` Executive trends
Incident risk over time, time to resolve by severity against the previous period, patch
compliance and controls-evidenced trajectories with the days to reach 95%, SLA breaches per
week with a four-week linear forecast (with a warning when the line explains little), and
comparisons by department, site and device group.

## Partial

### `[~]` Department means device group in reports
"Department risk" uses the device group, because devices carry no department of their own
unless you assign one under Organisation structure. Deployment risk in Insights is per
vendor, not per package. The behaviour pass reads at most 200,000 aggregate rows per read.

## Where in the console

- **Reports › Reports** (`/reports`): built-in reports, the custom builder, saved reports,
  schedules and links, files produced. Owners, admins and auditors.
- **Reports › Insights** (`/insights`): one tab per insight above. Analysts see the
  Behaviour tab only.
- **Reports › Report packs** (`/report-packs`) and **Reports › Compliance**
  (`/compliance`).

## API

Reports: `GET /api/v1/reports/catalog`, `POST /api/v1/reports/run`,
`POST /api/v1/reports/export`, `GET /api/v1/reports/builtin/{id}/export`,
`/api/v1/reports/saved` (CRUD, `run`, `share`, `export`), `/api/v1/reports/schedules`,
`/api/v1/reports/files`, `/api/v1/reports/links`.
Insights: `GET /api/v1/insights/patch-priorities|findings|proposals|data-exposure|evidence|executive`,
`POST /api/v1/insights/run`, `POST /api/v1/insights/proposals/{id}/submit|applied|dismiss`.

## Related

- [16-approvals-workflows.md](16-approvals-workflows.md)
- [21-insider-risk-self-service.md](21-insider-risk-self-service.md)
- [08-vulnerability-patch-management.md](08-vulnerability-patch-management.md)
