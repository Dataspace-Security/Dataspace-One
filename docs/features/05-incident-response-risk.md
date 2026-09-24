# Incident response & risk

Turns raw events into things a security analyst actually works: deduplicated incidents,
explainable risk scores, a searchable event stream, a verifiable audit trail. The analyst
surface, not the detection surface.

## Status

| Status | Items |
| --- | --- |
| Shipped | 5 |
| Not started | 2 |

## Shipped

### Event dedupe, incident correlation, explainable additive risk scoring
`internal/server/ingest`, `internal/server/risk`. Additive and explainable by design
rather than a black-box model — every point in a risk score traces to a named factor
(label rank, destination kind, working hours, verdict severity), which matters for analyst
trust and for an auditor asking "why was this scored high."

### Filtered, paginated event search
`internal/server/api`, the Events page. Keyset pagination on `occurred_at`, not
`OFFSET` — agents report continuously into the head of the list, and an offset would repeat
rows an analyst had already read. Every filter is a bound parameter in one statement, never
an assembled `WHERE` clause. Channel and verdict validate against the same allowlists the
console's own dropdowns use, tested to catch drift in either direction
(`TestTheConsoleFilterOffersOnlyRealChannels`).

### Hash-chained, verifiable audit log
`internal/audit`. Every administrative action, every policy change, every credential
operation. Chain verification is exposed both as a Compliance Center probe
(`audit_chain_intact`) and directly on the Audit page.

### Case management: assignment, SLA timers, escalation, breach email
`internal/server/store/triage.go`, `internal/server/store/events.go`,
`internal/server/maintenance/escalation.go`, `internal/server/mailer`. Answers the three
questions a security team larger than can track incidents by memory needs: who owns this
(`AssignIncident`, which also moves status to `investigating` so an owned incident stops
reading as unclaimed), by when (`sla_due_at`, set from the incident's severity the moment it
opens — four hours for `high`, one day for `medium`, five days for `low` — and restarted
rather than carried over when a resolved incident reopens, since a recurrence is a new
investigation, not a continuation of one whose clock already ran out), and what happens if
nobody acts (`escalated_at`, set once by a five-minute sweep the first time it finds an open
incident past its due time, which now also emails whoever the incident is assigned to — the
same `mailer.Sender` the sign-in OTP already uses, nil-safe the same way, so a deployment with
no SMTP relay configured still escalates, just silently). An unassigned incident still
escalates with no email sent — there is no owner's inbox to reach yet, not a case the sweep can
manufacture one for. This is a first slice of the SOAR-style playbooks gap below, not that
engine: one fixed action (email the assignee) on one fixed trigger (SLA breach), no rules, no
other actions. Resolving an incident does not clear `escalated_at`: closing the investigation
should not erase the fact that it once breached its SLA. The dashboard's "Overdue" tile and
the incidents list's per-row indicator both read the live comparison against `sla_due_at`
rather than waiting on the sweep's own interval, so an analyst sees a breach the moment it
happens, independent of whether the email lands.

### Data-flow / lineage visualisation
`internal/server/store` (`AggregateDataFlow`), `GET /api/v1/analytics/data-flow`, the Data
flow page. Rolls up labelled events by (label, channel, destination kind) over a window --
7/30/90 days or all time -- answering "where does our sensitive data actually go" as a
different read of the same rows the Events page already shows one at a time, not a new
collector. Unlabelled events (nothing matched a detector) are excluded on purpose: folding
them in would turn a map of where sensitive data goes into a map of all activity, which is a
different and much noisier question. Each edge reports how much was actually stopped
(`Event.Enforced`, not verdict alone -- a block issued while a kill switch or rollout ring
held enforcement off is not data that stayed put) alongside the total, so "escaped" is a
computed difference the reader can trust rather than a re-derived guess. No additional role:
visible to the same authenticated tenant that can already page through the event list this
aggregates. No new index -- see the `ListAuditEntries` precedent this codebase already
follows for a rollup over data nobody has measured the query pattern for yet.

## Not started

### User/entity behaviour analytics (UEBA)
Needs a year of event history to be credible, per [docs/ROADMAP.md](../ROADMAP.md) — data
collection has been running since M1, so the data this would train against already exists;
the feature itself does not. Baselines normal behaviour per user or role and flags
deviation (a download spike before resignation, an unusual access hour, a first-time
destination) as a layer on top of the content-based rules that exist today, which alone
miss insider risk that never trips a keyword.

### SOAR-style automated playbooks
Auto-quarantine, auto-open a ticket, auto-notify beyond the assignee (a manager, an on-call
rotation), triggered by a risk score crossing a threshold — beyond what the verdict itself
already does at decision time and beyond the one fixed assignee-email action the escalation
sweep now sends (above). No rules engine exists. Needs a rules-on-incidents engine distinct
from the policy-on-observations engine this product already has, and the ticketing
integration in [12-integrations.md](12-integrations.md) as one of its actions. Escalation's
own sweep is still the trigger this would hang off of first — "an incident just breached its
SLA" is the most obvious rule in such an engine, and today it drives exactly one action.

The ticketing action itself is no longer missing — an analyst can already file a ticket
from an incident's own page ([12-integrations.md](12-integrations.md)'s own entry has the
detail) — only the automatic trigger is. What remains here is unchanged: nothing fires that
action on its own, the way this gap always meant "auto-open a ticket."

## Related pillars

- [01-detection-classification.md](01-detection-classification.md),
  [04-policy-enforcement.md](04-policy-enforcement.md) — where every event this pillar
  correlates originates
- [03-ai-native-dlp.md](03-ai-native-dlp.md) — AI-usage anomaly detection is this pillar's
  UEBA gap, scoped narrowly to one channel
- [09-compliance-governance.md](09-compliance-governance.md) — the audit chain this pillar
  ships is one of that pillar's evidenced controls
- [12-integrations.md](12-integrations.md) — ticketing, the action a SOAR playbook would
  need
