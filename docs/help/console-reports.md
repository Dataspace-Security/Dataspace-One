# Console help: Reports

Where you stand, what to do next, and the evidence an auditor asks for. Other sections:
[Home and Incidents](console-home-incidents.md), [Protect](console-protect.md),
[Devices](console-devices.md), [Settings](console-settings.md).

### Compliance (`/compliance`)
The Compliance Center: controls for each framework in the catalogue (the DPDP Act 2023,
RBI, CERT-In, SEBI, IRDAI and PFRDA, ISO 27001 Annex A, PCI DSS, GDPR, CCPA, LGPD, HIPAA, SOC 2,
NIST CSF 2.0, CIS Controls v8, and patch-management controls; most as the data-protection
subset), each with the evidence the
product has for it and links to the live report or page that shows it. It never states more
than it can evidence: a control without evidence says so. India readiness checks (residency
pin, 180-day log retention, in-country distribution) are available through the API
(`GET /api/v1/compliance/india-readiness`), not yet on this page.

### Reports (`/reports`)
Owners, admins and auditors. Six executive and ten operational reports for any period,
compared with the previous one; a custom report builder; saved reports (private, workspace
or chosen roles); schedules, signed produced files, and expiring, revocable share links.
Export to CSV, Excel or PDF. See
[features/17-reports-insights.md](../features/17-reports-insights.md).

### Insights (`/insights`)
Owners, admins, auditors, and analysts (Behaviour tab only). Tabs: **Fix these first**,
**Behaviour**, **Remediation** (proposals), **Data exposure**, **Platform health**, **Fleet
optimisation**, **Compliance evidence** and **Executive trends**. All deterministic
statistics with the arithmetic shown; nothing here enforces anything, and behaviour
indicators raise no incident and no score.

### Audit log (`/audit`)
Every audited action: who did what, when, from where, including who viewed evidence and who
was refused. The log is hash-chained, so a deleted or altered entry is detectable, and can
be exported and verified (`dssonectl verify-audit`).

### Data flow (`/data-flow`)
Where sensitive data moved: from a team (device group), through a channel, to what the
policy did, and every label, channel and destination path.

### Report packs (`/report-packs`)
Owners, admins and auditors. The document a regulator is handed: one signed PDF per
framework with a cover page, a summary and, per control, its evidence and the links to the
live reports. On demand or on a schedule, with the history of every pack produced and
shareable, revocable links.
