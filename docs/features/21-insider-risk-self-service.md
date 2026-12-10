# Insider risk, remediation and self-service

Three things that sit between an alert and an outcome: **insider-risk indicators** that
help an analyst see a pattern across incidents, **remediation** of sensitive files already
sitting on devices, and a **self-service portal** where employees ask for what they need
instead of working around a rule.

PRD items 4 and 5 (incidents and insider risk), 39 (discovery remediation) and 40
(self-service and coaching); migrations 0550 to 0552.

## Status

| Status | Items |
| --- | --- |
| Shipped | 9 |
| Partial | 2 |
| Not started | 0 |

## Insider risk

The rule here (Rule 23) is **indicators only**. The only thing a person can do to an
indicator is mark it reviewed or dismissed. Nothing reaches a device or a person's access;
risk changes what happens only through a policy condition an administrator wrote. Every
view says so.

### `[x]` Repeat offenders
People with incidents in a rolling window at or over a threshold (defaults: 30 days, 3
incidents; false positives not counted). Shown on the incident list and detail, on people
risk and Insider risk, and as a 10-point factor in an event's risk score.

### `[x]` Cross-channel chains
The same person or the same file (by content hash) across channels within a window
(default 72 hours): for example, a file downloaded, renamed, then copied to USB.

### `[x]` Unusual volume against a person's own baseline
Bulk copying, USB volume, printing and downloads compared with each person's own 14-day
median. "Downloads" means files written to a Downloads folder (or a download operation),
because the agent has no separate download channel.

### `[x]` Timelines
Per person and per file.

## Remediation of data at rest

### `[x]` Preview, then act in bulk
Choose findings by label, path, dataset or device, or pick them one by one. Actions:
encrypt, apply a label, move to a secure folder (set per OS), quarantine, delete, or ask the
owner. A dry run shows the count, sample paths, devices and what would be skipped. A run is
limited by the workspace maximum (default 500) and is refused unless it names the count you
previewed.

### `[x]` Signed device actions, two-person delete
Each action reaches the device as a signed `remediate` command. Delete always needs a second
person's approval, and the approval's id is inside the signed grant: the agent refuses a
delete without it.

### `[x]` History, undo and exposure
Each finding has a remediation history. A move or quarantine can be undone for the undo
window (default 14 days). Exposure per label is shown before and after.

### `[x]` Owner clean-up tasks
The file's owner (the account whose home folder holds it, else the device's main user) gets a
task with a deadline: confirm, keep with a justification, or ask security to secure it.
Ignored tasks escalate to owners and administrators.

## Self-service

### `[x]` A portal for employees
An employee signs in to the console with the employee role and sees **My activity** (their
own recent events, unless the workspace hides them) and **My requests**: ask for USB
access, a DLP exception or software, track it, and withdraw it. Someone else decides it in
**Incidents › Self-service**. The browser's block and warn prompt links straight to the
portal with the rule name filled in (nothing else is put in the link).

The portal and coaching notes are in English, Hindi, Marathi, Tamil, Telugu, Bengali,
Kannada and Gujarati, with right-to-left layout supported. The portal, its pages and the
browser prompt are checked for WCAG 2.1 AA issues in the console's tests.

## Partial

### `[~]` Approving a request does not carry it out
Approving a self-service request records the decision and tells the person, but does not by
itself allow the USB device, write the exception or install the software; an administrator
does that in the usual place. Requests use their own queue (Incidents › Self-service).

### `[~]` Remediation covers endpoint findings only; translations unreviewed
Findings from cloud connectors are acted on from the connector page instead
([15-cloud-database-connectors.md](15-cloud-database-connectors.md)). The six regional
translations have not had a native speaker's review, and a workspace's own coaching
wording is English and Hindi only.

## Where in the console

- **Incidents › Insider risk** (`/insider-risk`, timelines at `/timeline`): owners, admins,
  analysts, auditors.
- **Devices › Remediation** (`/remediation`): plan, exposure, history, settings.
- **Incidents › Self-service** (`/service-requests`): the queue.
- Employees: **My activity** (`/my-activity`) and **My requests** (`/my-requests`).

## API

`GET /api/v1/insider-risk/repeat-offenders|anomalies|settings`,
`POST /api/v1/insider-risk/anomalies/{id}/review`, `GET /api/v1/incidents/{id}/chain`;
`POST /api/v1/remediation/preview|run`, `GET /api/v1/remediation/actions|exposure|settings`,
`POST /api/v1/remediation/actions/{id}/undo`, `GET /api/v1/findings/{id}/remediation`;
`GET/POST /api/v1/me/service-requests`, `POST /api/v1/me/service-requests/{id}/withdraw`,
`GET /api/v1/service-requests`, `POST /api/v1/service-requests/{id}/decide`.

## Related

- [05-incident-response-risk.md](05-incident-response-risk.md)
- [17-reports-insights.md](17-reports-insights.md): behaviour indicators.
- [22-privacy-controls.md](22-privacy-controls.md)
