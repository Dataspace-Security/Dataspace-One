# Compliance & governance

Turns everything the platform observes into evidence a compliance officer can sign off on
— and, distinctively for this codebase, is disciplined about never claiming a control is
satisfied by more than a probe can actually support.

## Status

| Status | Items |
| --- | --- |
| Shipped | 4 |
| Not started | 6 |

## Shipped

### Control-framework mapping with live probes
`internal/server/compliance`. ISO 27001, RBI, DPDP, PCI-DSS. Every probe is attached to
exactly the controls it can evidence — `transport_verified` is attached to DPDP s.8(4)
(reasonable security safeguards) but deliberately not to PCI 4.2.1, because that control is
about the customer's own card data leaving an endpoint, not this product's own uplink, and
stretching the mapping to cover it would be the overclaim this mechanism exists to
prevent. A structural test (`TestEveryProbeIsCitedByAControl`) catches a probe orphaned
from every framework.

### Data-inventory freshness and discovery-coverage probes
`compliance/probes.go`. Answers "is there a *current* inventory," dated from the newest
completed scan rather than from a finding — a scan that ran and found nothing is still
evidence of currency, and dating from findings alone would call a clean estate stale.
Paired with `discovery_running`, which catches a fleet where scanning silently died on
part of the estate: a current inventory of the endpoints that kept working is not the same
claim as a current inventory of the fleet.

### Restore/backup verification as an explicit control
`internal/server/preflight`. `-verify` walks every sealed value in a restored database and
proves it is actually openable, not just present — `pg_dump` and `pg_restore` prove
presence; this proves the KEK or KMS key that sealed each value still opens it. This is the
honest answer to "do you test your backups," an explicit control in ISO 27001 A.8.13, and
one most products satisfy with "the service started," which this repository's own README
calls out as not evidence of much.

### Per-tenant retention with audited, batched deletion
`internal/server/retention`. Deletes data past its window using `for update skip locked`
so sweepers work in parallel rather than blocking behind each other, and every deletion is
itself audited.

## Not started

### Exportable, scheduled evidence reports (PDF)
CSV export exists per README.md. PDF export for an auditor who wants a document, not a
spreadsheet, is not built.

### AI-governance framework
EU AI Act-shaped: which data went into which AI vendor, under what contract terms. Needs
the egress proxy and vendor-risk feed in [03-ai-native-dlp.md](03-ai-native-dlp.md) to have
data to evidence — this pillar's job would be a new framework mapping against that data,
using the same probe mechanism already proven above, not a new evidencing subsystem.

### Regulatory packs beyond India
Everything evidenced today is ISO 27001, RBI, DPDP, PCI-DSS. GDPR, CCPA, and LGPD have no
control mappings. The compliance-probe mechanism itself is real and reusable — a genuinely
global one-stop platform needs these as more packs against the existing probes, not a
rebuild of the mechanism.

### Data-subject rights automation (DSAR)
"Find and export/erase everything the product holds about this person" — across events,
evidence, discovery findings, and audit records — has no dedicated workflow. Retention
deletes data past its window on a schedule; nothing here answers a subject's own access or
erasure request on demand. Needs a cross-table query keyed on a person identifier (email,
employee ID) spanning every table that can name one, which does not exist as a single
capability today even though the tenant-scoped tables it would query all already do.

### Automated breach-notification drafting
Pre-filling the regulator-facing report a severe incident requires (DPDP's, for instance).
No code. The audit trail and risk score already hold everything such a draft would need —
this is a templating and drafting layer on top of existing data, not new data collection.

### Independent security audit and a disclosed vulnerability-reporting process
No `SECURITY.md`, no stated penetration-test cadence, no public disclosure policy. Covered
in more operational depth in
[13-production-readiness-operations.md](13-production-readiness-operations.md); listed
here too because it is the kind of evidence a bank's own procurement security review asks
for before this product's own compliance-probe mechanism becomes relevant to them at all.

## Related pillars

- [01-detection-classification.md](01-detection-classification.md),
  [02-data-channels.md](02-data-channels.md) — what every probe here ultimately evidences
- [03-ai-native-dlp.md](03-ai-native-dlp.md) — the AI-governance framework's data source
- [13-production-readiness-operations.md](13-production-readiness-operations.md) — the
  operational half of "solid," distinct from this pillar's evidenced-control half
