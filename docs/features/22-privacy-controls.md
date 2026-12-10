# Privacy controls

A DLP product records what people do with data, so it has to be careful about the people
too. These controls limit how much of a person the console shows, what the agent watches
at all, and how much evidence it keeps, and they give a data-protection officer a record
of processing to file.

PRD item 38 (commits ad44f598, a6caa8c2, 51684c6c, a1d1db08; migrations 0441, 0442).

## Status

| Status | Items |
| --- | --- |
| Shipped | 7 |
| Partial | 1 |
| Not started | 0 |

## Shipped

### `[x]` Pseudonyms until a case is opened
With pseudonyms on, the console shows a stable pseudonym instead of a person's name in
lists, incidents and reports. A failure to work out who may see names hides every name
rather than showing them.

### `[x]` Four-eyes reveal
Seeing the real name behind a pseudonym needs two people: one member asks (with a reason)
on the incident, a **different** member approves, and the reveal lasts for a set number of
hours. Both acts are audited. It is on by default when pseudonyms are on, and only the
owner can switch it off. Under four-eyes reveal no standing permission shows names, owners
included: everyone goes through a request.

### `[x]` Monitoring-scope exclusions
Folders, website patterns and weekly time windows the agent does not observe at all (not
just "does not upload"). They travel in the signed policy bundle, so a person's personal
folder or lunch hour is outside the product's view on the device itself.

### `[x]` Hash-only evidence
With `capture_evidence: hash` a policy keeps, for each match, only the count per detector
and a SHA-256 of the content: no fragment of any value, masked or not.

### `[x]` Evidence views are audited
Opening match evidence, an AI conversation transcript or a retrieved file is audited,
whether it succeeds or is refused. A test keeps it that way.

### `[x]` Records of processing
A record of processing activities generated from the workspace's own settings (purpose,
data subjects, which channels are monitored and which data categories, evidence levels and
who may view evidence, retention, how people are identified, exclusions, and the employee
notice), as JSON or CSV, for the data-protection officer.

### `[x]` Employee notice
A public page per workspace (`/notice/<workspace>`) telling employees what is recorded,
what is never collected, how long it is kept and whom to contact. The browser's block and
warn prompts link to it. Employees can see their own activity and report a false positive
(see [21-insider-risk-self-service.md](21-insider-risk-self-service.md)).

## Partial

### `[~]` What the product cannot promise
Only the owner can change whether names are shown as pseudonyms, and the owner can turn
four-eyes reveal off; these are the workspace's choices, not guarantees the product makes
on its own. Retention and legal hold
are separate settings ([09-compliance-governance.md](09-compliance-governance.md)). Data
subject requests (search, export and erasure) are on Settings › Retention & legal hold, and erasure waits while
a legal hold is in force.

## Where in the console

**Settings › Employee notice & privacy** (`/settings/employee-notice`): the notice,
pseudonyms and four-eyes reveal, monitoring-scope exclusions, and records of processing.
Reveal requests are made and approved from an incident.

## API

`GET/PUT /api/v1/privacy`, `GET/PUT /api/v1/privacy/monitoring-exclusions`,
`GET /api/v1/privacy/records-of-processing`, `GET /api/v1/reveal-requests`,
`POST /api/v1/incidents/{id}/reveal-requests`,
`POST /api/v1/reveal-requests/{id}/approve|deny|cancel`.

## Related

- [09-compliance-governance.md](09-compliance-governance.md)
- [compliance/INDIA_READINESS.md](../compliance/INDIA_READINESS.md)
