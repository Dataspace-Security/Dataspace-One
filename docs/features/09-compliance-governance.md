# Compliance & governance

Turns everything the platform observes into evidence a compliance officer can sign off on
— and, distinctively for this codebase, is disciplined about never claiming a control is
satisfied by more than a probe can actually support.

## Status

| Status | Items |
| --- | --- |
| Shipped | 13 |
| Partial | 1 |
| Not started | 0 |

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

`retention_settings.updated_by` has been written on every save and read back over
`GET`/`PUT /api/v1/retention` since the migration's own comment named the reason ("who
shortened retention, and when, is a question an auditor asks") -- but the console never
showed even the id, only when a change happened, never who made it. `UpdatedByEmail`
resolves it the same way `Device.RetiredByEmail` and `Incident`'s own
`AssignedEmail`/`ResolvedEmail` already do: `RetentionSettingsFor` gains a `left join
users`, and `PutRetentionSettings`'s upsert -- which cannot join directly inside a plain
`insert ... returning` -- is wrapped in a `with upserted as (...)` CTE so its own return
value carries the resolved email too, not just the next read. Empty, not an error, when
the account that made the change has since been deleted (the same `on delete set null`
the migration already applies to the column) or when no change was ever recorded. The
Compliance page's Retention card now reads "Configured 3 days ago by admin@bank.example,"
not just "Configured 3 days ago." Mutation-tested at the store layer (breaking either
join reproduces an empty email where the real one belongs) and checked through the actual
HTTP envelope both handlers return, not just the store read. Live-verified against a real
running server: drove the same PUT the console's own save button calls from within the
loaded Compliance page, then confirmed the page's own re-rendered note showed the acting
admin's email, not a raw id or nothing at all.

### Data-subject access requests: find, export, and erase
`internal/server/store/dsar.go`, `internal/server/api/dsar.go`, the Compliance page's
"Data subject requests" card. Answers "what does this database hold about this person" by
email across events, incidents, investigation notes, approval requests, and the audit
log, and can now erase what it finds. Admin-only and itself audited (`dsar.export`,
`dsar.erase`), on the reasoning that assembling a dossier on one named colleague, or
irreversibly redacting one, is narrower and more sensitive than the audit-log read the
auditor role already has. Deliberately does not surface discovery findings: at-rest files
are keyed on device, and no table links a device to a human owner, so the response itself
states that limitation (`coverage_note`) rather than silently omitting it. Every category is
capped at 500 rows with a `truncated` flag, the same convention every other list endpoint in
this codebase already uses.

Erasure (`EraseSubjectData`) redacts the identifier out of the four free-text columns that
copy it and outlive the account it came from: `events.actor_user`, `incidents.user_ref`,
`incident_notes.author_email`, `approval_requests.actor_user` -- to a fixed `[erased]`
placeholder, in one transaction, idempotently. `audit_log` is the one deliberate, permanent
exception: it is append-only and hash-chained (`0002_rls.sql` revokes update/delete on it
entirely), so redacting a row would break chain verification for every row after it -- the
explicit carve-out DPDP and GDPR both allow erasure to make for records a controller is
separately obligated to keep. An incident note's own investigation text is not touched
either: only who wrote it is erased, not what they wrote, a call this function does not make
unilaterally. `events` and `incident_notes` needed new column-level grants
(`0038_dsar_erasure_grants.sql`) neither table had before -- `events.actor_user` was part of
the same "an event is a report of something that happened, immutable except a named
exception" set `0005_events.sql` already carves `incident_id`/`risk_score` out of, and
`incident_notes` had no UPDATE grant of any kind.

The console gives erasure its own weight rather than a bare delete button: a warning naming
exactly what will be redacted, and a "type the identifier to confirm" gate before "Erase,
permanently" is even clickable -- nothing else in this console currently asks for that,
because nothing else here is this hard to take back. Live-verified against a real server:
search, confirm gate correctly disabled until the identifier is retyped exactly, erase, and
the same search re-run automatically afterward showing every count at zero -- proof the
identifying link is actually gone, not just a claimed success message. That live run also
caught a real, pre-existing bug in the export path predating this work: `FindSubjectData`
returned a nil (not empty) Go slice for a category nothing matched, which `encoding/json`
marshals as `null`; a client typed for an array and calling `.length` on what the wire
actually sent crashed outright the moment a search-after-erase (or any search matching
nothing) hit a category that had never been non-empty. Fixed at the source, not just this
call site, since anything reading `SubjectRecord` was exposed to it.

**Legal holds.** While the workspace has a legal hold in force (`0120_legal_holds.sql`,
set and released by an owner on the Retention page), retention deletes nothing of the
workspace's, and an erasure request erases nothing of the person's: every table erasure
reaches -- events (linked to an incident or not), incidents, incident notes, the comments on
their employee reports, approval requests, exception grants, stricter-on-repeat blocks,
tamper reports, clean-up tasks and remote sessions -- is counted instead of changed. The
request is still recorded in `dsar_erasures`, with zero erased counts and a `withheld` object
(`0121_dsar_erasure_withheld.sql`) listing each kept category with its count, reason
`legal_hold` and when the hold was set; never the hold's own reason, since the record is read
back into the person's export. The erase response, the Compliance page's notice and "Earlier
erasures" row, and the export's plain-text summary all say the data was kept because of a
legal hold. Releasing the hold erases nothing by itself and nothing is queued: a new erasure
request after the release erases as usual.

### Automated breach-notification drafting
`internal/server/compliance/breach_notification.go`, the incident detail view's "Draft
breach notification" link. Assembles a plain-text starting point for the regulator-facing
report a severe incident may require, from data this product already holds: the incident's
own record, the events behind it (aggregated by detector and label, never the redacted
evidence itself), and its slice of the audit log as a timeline. Every regulatory fact this
product cannot actually know — which regulation applies, the notification deadline, how many
Data Principals were affected, whether anyone was actually notified — is left as an explicit
`[TO COMPLETE]` field rather than invented, the same restraint the DPDP s.8(5) control
mapping above already commits to. Auditor-gated, like the rest of this file's governance
reads, and itself audited (`incident.breach_notification_draft`).

### Point-in-time compliance archive, with a detail view
`internal/server/compliance/snapshot.go`, `internal/server/store/compliance.go`. A daily,
append-only evaluation (`compliance_snapshots`) answering the question the live page
cannot: "how were you doing on the 12th," after the evidence behind that day has since
rolled off its own retention. Filed automatically once a day, or on demand
(`POST /api/v1/compliance/snapshots`, admin-only, a no-op if today already has one — the
archive never overwrites).

Newly wired this round: the Compliance page's "Recorded history" table only ever showed
each day's aggregate counts, even though `GET /api/v1/compliance/snapshots/{date}` had
carried the full per-control breakdown since the archive itself was built — a real gap
found by auditing every registered API route against what the console actually calls,
not by a feature request. Clicking a row now fetches and renders that date's own document
inline, reusing the same `FrameworkCard` component the live page renders with (extracted
from it for exactly this reuse, and given its own local expand state per card rather than
one shared across the page, so a live card and an archived one can each have a different
control's evidence open at once). The stored document is a frozen `{frameworks,
evaluated_at}` snapshot from the day it was taken, not recomputed, so what a reader sees
for a past date is what was true then, not what the same controls read now.

### Regulatory packs beyond India
`internal/server/compliance/catalogue.go` now carries three more packs beyond DPDP/RBI/
CERT-In/ISO 27001/PCI DSS — the EU GDPR, the California CCPA (as amended by the CPRA), and
Brazil's LGPD — reusing exactly the same 24 probes DPDP already evidences. No new probe was
written for any of them, per this gap's own original framing that the mechanism needed more
packs, not a rebuild: security of processing (GDPR Art. 32(1) / CCPA s.1798.81.5(b) / LGPD
Art. 46) all map to the same `enforcement_active`/`policies_enforcing`/`secrets_sealed`/
`secrets_openable`/`deployment_key_intact`/`transport_verified` set DPDP s.8(4) already
uses; breach notification (GDPR Art. 33(1) / CCPA s.1798.82 / LGPD Art. 48) to
`incident_response_active`/`audit_chain_intact`; retention (GDPR Art. 5(1)(e) / CCPA
s.1798.100(a)(3) / LGPD Art. 16) to `retention_bounded`. Each framework also carries at
least one control that deliberately maps to no probe at all — an individual data-subject
erasure request (GDPR Art. 17, CCPA s.1798.105, LGPD Art. 18) and, for GDPR specifically, an
organisational processing record (Art. 30) — rather than stretch a mapping to cover an
obligation no endpoint telemetry can attest to, the same honesty DPDP's own DPO control
already holds itself to.

Every citation in all three packs was checked against the regulation's actual text via web
search before being written down, not paraphrased from memory, given what a wrong legal
citation in a compliance catalogue would cost the person who trusted it. Verified live, not
only against the unit suite: evaluated all three through the real `GET /api/v1/compliance`
and `.../export.csv` endpoints against a freshly seeded tenant on a real Postgres — an
unconfigured tenant correctly shows gaps where configuration is genuinely missing and
satisfied where infrastructure is active by default, the same honest mix DPDP's own
evaluation already produces, confirmed independently for GDPR, CCPA, and LGPD rather than
assumed to transfer.

- Tested end to end: `TestTheCatalogueCoversTheMarket` asserts all eight framework ids are
  present; `TestEveryMappingNamesARealProbe` and `TestEveryControlIsWellFormed` (both
  pre-existing, framework-agnostic) validate every new control automatically. Mutation-
  tested: removing a framework from the catalogue, and blanking a manual control's note,
  both confirmed to fail the relevant test before being reverted.

### Exportable evidence reports (PDF)
`internal/server/compliance/pdf.go`, `GET /api/v1/compliance/export.pdf`, an "Export PDF"
button on the Compliance page next to the existing CSV one. Same evaluation CSV already
serves -- one framework's controls, evidence and all -- laid out as a document an auditor
can attach to an email or hand upward, rather than a spreadsheet only a GRC tool's importer
wants. Not scheduled: this closes the "exportable" half of the gap that used to name both;
a recurring, unattended delivery of the same document is a distinct piece of work (a
schedule, a destination, a failure path when nobody is watching for it) this entry no longer
claims.

Hand-rolled rather than a new dependency, on the same reasoning
[11-platform-deployment.md](11-platform-deployment.md)'s KMS-backend entry and
[docs/adr/0009-build-integrity.md](../adr/0009-build-integrity.md) already give for this
codebase's eight-direct-dependency discipline: a report that is a title, per-control prose,
and page numbers is well within the bare PDF object model (ISO 32000-1) without a rendering
engine. No embedded fonts -- Helvetica and Helvetica-Bold are two of the fourteen standard
fonts every conforming PDF reader already carries. Paginates for real: a tenant's full
evaluation is dozens of controls across several frameworks, so the writer tracks vertical
position across pages rather than assuming one page is enough, with a numbered footer on
every page. Text wraps at word boundaries using a deliberately conservative per-character
width estimate (never narrower than Helvetica's real advance width), so a long evidence
string is pushed to a new line rather than silently overrunning the page margin; a single
token longer than the page (a URL, an identifier) hard-breaks by character instead of being
clipped. Every string is sanitised to printable ASCII before being written and escaped for
PDF's `(...)` literal-string syntax, so punctuation in a probe's own evidence text --
already exercised by CSV's own punctuation test -- cannot corrupt the content stream; the
status line is coloured (red for a gap, green for evidenced) the same distinction the
console's own badges already draw.

Tested end to end: a structural validator that parses the emitted xref table and confirms
every recorded byte offset actually points at the object it claims to (not just that the
library that wrote it also reads it back, since there is no library -- this is the same
document a real reader opens), pagination under 60 controls, word-wrap and hard-break width
bounds, ASCII sanitisation, and an API-layer test proving the full path -- real tenant, real
probes, a real `Content-Type: application/pdf` response carrying the tenant's own name.
Mutation-tested: disabling the page-break check, breaking the character-width estimate,
zeroing the xref offsets, dropping the tenant-name lookup, and removing the "not configured"
guard were each independently confirmed to fail a distinct test before being reverted.
Live-verified against a real running server and a real browser session: downloaded a genuine
45KB, seven-page report from a seeded tenant with real DPDP findings through both a direct
request and the console's own "Export PDF" link (Playwright, reusing the signed-in session's
cookie jar the way a real click would), confirmed the PDF header, trailer, and xref table are
all well-formed, and confirmed the extracted page text carries the tenant's name, the real
control text, and real evidence strings -- not a placeholder.

### AI destinations
`GET /api/v1/ai-governance` lists hosts already named on an AI prompt or
response, with the enterprise or consumer label when the workspace set one.
A host with no label says the tier is unknown. It does not record a vendor
contract, and it does not record which data was sent. A host the agent never
saw is absent.

### NIST CSF 2.0, CIS Controls v8, and live evidence links
Added December 2026 (Part K). Both frameworks are in the catalogue beside DPDP, RBI,
CERT-In, SEBI, IRDAI, PFRDA, ISO 27001, PCI DSS, GDPR, CCPA, LGPD, HIPAA and SOC 2. Every
control links to the live reports and console pages that evidence it, and report packs print
those links per control.

### Privacy controls
Added December 2026 (PRD 38). Four-eyes reveal, monitoring-scope exclusions, hash-only
evidence, audited evidence views and generated records of processing:
[22-privacy-controls.md](22-privacy-controls.md).

### India readiness and CERT-In reports
Added December 2026 (PRD 49). [compliance/INDIA_READINESS.md](../compliance/INDIA_READINESS.md);
a CERT-In report export on every incident with the 6-hour deadline; readiness checks for an
Indian residency pin, 180-day log retention and in-country distribution
(`GET /api/v1/compliance/india-readiness`).

## Partial

### Independent security audit and a disclosed vulnerability-reporting process
The disclosure half is shipped: [SECURITY.md](../../SECURITY.md), cross-linked from
[SUPPORT.md](../SUPPORT.md), and counted under
[13-production-readiness-operations.md](13-production-readiness-operations.md#disclosed-vulnerability-reporting-process).
Still `[~]` here for the audit half only — an independent, third-party pentest or security
audit has not happened, and is the kind of evidence a bank's procurement review asks for
before this pillar's compliance-probe mechanism is relevant to them at all.

## Related pillars

- [01-detection-classification.md](01-detection-classification.md),
  [02-data-channels.md](02-data-channels.md) — what every probe here ultimately evidences
- [03-ai-native-dlp.md](03-ai-native-dlp.md) — the AI-governance framework's data source
- [13-production-readiness-operations.md](13-production-readiness-operations.md) — the
  operational half of "solid," distinct from this pillar's evidenced-control half
