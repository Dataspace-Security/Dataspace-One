# Incident response & risk

Turns raw events into things a security analyst actually works: deduplicated incidents,
explainable risk scores, a searchable event stream, a verifiable audit trail. The analyst
surface, not the detection surface.

## Status

| Status | Items |
| --- | --- |
| Shipped | 4 |
| Not started | 3 |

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

### Case management: assignment, SLA timers, escalation
`internal/server/store/triage.go`, `internal/server/store/events.go`,
`internal/server/maintenance/escalation.go`. Answers the three questions a security team
larger than can track incidents by memory needs: who owns this (`AssignIncident`, which also
moves status to `investigating` so an owned incident stops reading as unclaimed), by when
(`sla_due_at`, set from the incident's severity the moment it opens — four hours for `high`,
one day for `medium`, five days for `low` — and restarted rather than carried over when a
resolved incident reopens, since a recurrence is a new investigation, not a continuation of
one whose clock already ran out), and what happens if nobody acts (`escalated_at`, set once
by a five-minute sweep the first time it finds an open incident past its due time). Escalation
today is a flag, not a notification channel — nothing pages anyone yet, which is what the
SOAR-style playbooks gap below would add. Resolving an incident does not clear
`escalated_at`: closing the investigation should not erase the fact that it once breached its
SLA. The dashboard's "Overdue" tile and the incidents list's per-row indicator both read the
live comparison against `sla_due_at` rather than waiting on the sweep's own interval, so an
analyst sees a breach the moment it happens.

## Not started

### User/entity behaviour analytics (UEBA)
Needs a year of event history to be credible, per [docs/ROADMAP.md](../ROADMAP.md) — data
collection has been running since M1, so the data this would train against already exists;
the feature itself does not. Baselines normal behaviour per user or role and flags
deviation (a download spike before resignation, an unusual access hour, a first-time
destination) as a layer on top of the content-based rules that exist today, which alone
miss insider risk that never trips a keyword.

### SOAR-style automated playbooks
Auto-quarantine, auto-notify a manager, auto-open a ticket, triggered by a risk score
crossing a threshold — beyond what the verdict itself already does at decision time. No
code. Needs a rules-on-incidents engine distinct from the policy-on-observations engine
this product already has, and the ticketing integration in
[12-integrations.md](12-integrations.md) as one of its actions. Escalation's own sweep
(above) is the trigger this would hang off of first — "an incident just breached its SLA" is
the most obvious rule in such an engine, and today it only sets a flag.

### Data-flow / lineage visualisation
The event store already knows every channel, label, and destination an incident touched;
nothing renders it as a map of where sensitive data actually moves across the org over
time. Today's dashboard is incident-first, not flow-first — a real gap for "show me where
our data goes," which is the pitch this product's own README leads with for the discovery
feature. Needs a new console view aggregating existing event data by (label × channel ×
destination) over a time window, not new server-side data collection.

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
