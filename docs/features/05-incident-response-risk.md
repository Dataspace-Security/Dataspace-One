# Incident response & risk

Turns raw events into things a security analyst actually works: deduplicated incidents,
explainable risk scores, a searchable event stream, a verifiable audit trail. The analyst
surface, not the detection surface.

## Status

| Status | Items |
| --- | --- |
| Shipped | 18 |
| Partial | 0 |
| Not started | 0 |

## Shipped

### Event dedupe, incident correlation, explainable additive risk scoring
`internal/server/ingest`, `internal/server/risk`. Additive and explainable by design
rather than a black-box model — every point in a risk score traces to a named factor
(label rank, destination kind, working hours, privileged actor, verdict severity), which
matters for analyst trust and for an auditor asking "why was this scored high."

`risk.Input.PrivilegedUser` was one of those factors in name only until now: declared,
weighted (+10, "actor holds elevated rights"), and documented since the scorer was written,
with no code path anywhere that ever set it -- the identical shape `OffHours` was in before
`internal/server/ingest/hours.go` shipped, for the identical reason: the server had no
notion of which actor held elevated rights for any given tenant. `users.Role` does not
answer this -- it governs console login access, keyed by email, and
`store.IncomingEvent.ActorUser` is an OS-reported username the agent sends (see
`internal/server/api/myactivity.go`'s own doc comment: "an OS username the agent reports,
not a login"), an inconsistent, agent-dependent string with no established join to a login
row. A tenant now names the actors it wants scored as privileged directly
(`tenants.privileged_users`, migration `0041`, mirroring `allowed_domains`'
list-of-identifiers shape), a `GET`/`PUT /api/v1/privileged-users` setting readable by
every role and admin-only to change, the same pattern working hours and the risk ticket
threshold already established. `internal/server/ingest/privileged.go`'s matcher is a
case-insensitive *exact* match against the whole `ActorUser` string, deliberately not a
fuzzy or domain-aware one: an email, a bare OS username, and a Windows domain-qualified name
(`BANK\priya`) are three distinct identifiers to it, not variations of one, because guessing
equivalence between them risks matching the wrong person at a multi-domain tenant who
happens to share a local part. An admin lists every form an actor's own endpoints actually
report (visible on the Events page) rather than this product guessing which forms are the
same person. Mutation-tested at the matcher (an actor string that does not exactly match a
configured identifier is proven, not assumed, to score as ordinary) and end-to-end against a
real ingest (`TestPrivilegedUserReachesTheStoredScore`: an otherwise-identical event by a
configured actor scores higher than one by an unconfigured actor, with a `privileged_user`
factor in the stored explanation) the same way `TestOffHoursReachesTheStoredScore` already
proved the identical class of defect for working hours.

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

### First time to a destination
Ten points when this person has no earlier browser-upload, AI-prompt, or
AI-response event to this exact destination. The event being scored is not
in the table yet, so a count of zero is a first time. A lookup that fails
adds nothing: unknown is not a first time. An empty destination adds
nothing. This is one comparison, not a baseline of normal behaviour.

### File events from someone leaving
Twenty or more file events from one person in an hour add 10 points, and
only when that person is on the leaving list. The event being scored is
included. Fewer than twenty adds nothing. Someone who is not on the list
adds nothing, however many file events they have. A count that cannot be
read adds nothing. The count does not say the files were different, and it
does not say the person is about to resign.

### Leaving, outside working hours
Ten points when the actor is on the leaving list and this event is outside
the workspace's working hours. Either condition on its own keeps its own
factor and does not add this one. It uses the hours the workspace already
set. It does not learn the hours this person usually works.

### Incident response hours
`internal/server/slahours`, migration `0392_incident_sla.sql`, Settings → Risk scoring.
High, medium, and low each have a number of hours. A new incident, and a
reopened one, uses the number for its severity. A severity that is neither
high nor low uses the medium number. A workspace that has not set them gets
4, 24, and 120 hours, which is what every incident used before. An incident
already open keeps the time it was given. Each number is from 1 to 720.
This is not a support contract.

### First time on a channel
Ten points when this person has no earlier event on this channel. The
channels are the ones that move data off the machine: removable media,
cloud sync, browser upload, email, an AI prompt or response, a code push,
print, clipboard, a network share, a screenshot, and an archive. File
activity and a file-integrity change are not in that set. The event being
scored is not in the table yet, so a count of zero is a first time. A
lookup that fails adds nothing. This is not a baseline of what this
person, or their role, usually does.

### Secret-shaped match
Ten points when the event names a secret-shaped detector at least once:
an AWS key, a private key, a JWT, a GitHub token, a Google API key, a
Slack token, a Stripe live key, an Azure storage key, or a database
connection string that carries a password. The matched text is not a
score input. A card number or an identity number does not add this
factor. The points do not say the key is still live, and nothing is rotated.

### Privileged, outside working hours
Ten points when the actor is on the privileged list and this event is
outside the workspace's working hours. Either condition on its own keeps
its own factor and does not add this one. It uses the hours and the list
the workspace already set. It does not learn the hours this person usually
works.

### Privileged, and a secret-shaped match
Ten points when the actor is on the privileged list and a secret-shaped
detector matched on this event. Either condition on its own keeps its own
factor and does not add this one. The matched text is not a score input.
The points do not say the key is still live.

### SOAR-style automated playbooks
Still no rules-on-incidents engine — what exists are the two triggers that gap always named
first for the one action this product already takes (file a ticket): "an incident just
breached its SLA," riding the escalation sweep's own exactly-once event (`escalated_at is
null` in `EscalateOverdueIncidents`) the same way its assignee email already does, and now
also "an incident's risk score just crossed a tenant-configured number,"
`MarkRiskThresholdBreached`'s own exactly-once event (`risk_threshold_breached_at is null`,
the identical shape). A destination in [12-integrations.md](12-integrations.md)'s ticketing
integration can set `auto_file_ticket`, and either trigger calls the same
`internal/server/maintenance.autoFileTickets` helper — refactored to take a tenant and
incident id rather than a trigger-specific shape, since both triggers need only that —
which files a ticket to every opted-in, enabled destination the moment its own trigger
fires: `ticketing.CreateTicket`, the identical path an analyst's own "Create ticket" button
already uses, health (`RecordTicketingSuccess`/`RecordTicketingFailure`) recorded the same
way regardless of which trigger, or a human, filed it. A destination with a signed secret
and no sealer configured refuses to send unsigned, the same fail-closed rule
`handleCreateTicket` follows, rather than degrading to an unsigned delivery silently.

The threshold itself (`tenants.risk_ticket_threshold`, nullable — a tenant opts in
explicitly) is a `GET`/`PUT /api/v1/risk-ticket-threshold` setting, readable by every role
the same reason working hours and retention already are (it explains why an incident got a
ticket filed for it), admin-only to change and audited. No email notification on this
trigger, unlike SLA breach: a risk score crossing a tenant-wide number is not "yours to
answer for" the way an assigned incident's SLA is, and inventing a recipient for it would be
the same overclaim this codebase's own compliance-probe discipline already refuses
elsewhere.

Live-verified: the console's threshold card (`web/console/src/pages/Ticketing.tsx`, next to
the existing SLA-breach toggle) saves through a real PUT and reads back through a real GET
after a full page reload, not just optimistic local state; turning it off and back on, and
the server's own range validation (0-100) surfacing as a native browser constraint before a
request is even sent, and again server-side for any caller that bypasses the browser.
Mutation-tested at the store layer (the idempotency guard, the `>=` threshold comparison,
tenant scoping) and the sweep layer against real Postgres: an incident at or above the
threshold is marked and ticketed exactly once across repeated sweep passes, one below it or
with no threshold configured is left alone, a resolved incident is skipped, and a signed
destination with no sealer configured is refused rather than sent unsigned — the identical
proof the SLA-breach trigger already had, now duplicated for this one.

A code-review pass caught a real interaction the two triggers' own isolated tests missed: an
incident that is simultaneously overdue on its SLA and above its tenant's risk threshold —
exactly the incident shape both triggers exist to catch — was filed twice in the same sweep
pass, once per trigger, since each trigger's own idempotency guard only stops a *second
sweep* from re-touching it, not the *other trigger* in the same one.
`escalationSweepOnce` now dedupes by incident id across both triggers within one pass
(`filedThisPass`) before either can call `autoFileTickets`. Regression-tested and
mutation-tested directly: an incident seeded to breach both triggers at once gets exactly
one ticket; reverting the dedupe reproduces two, confirming the test depends on the fix
rather than passing regardless.

Both triggers' own timestamps (`escalated_at`, `risk_threshold_breached_at`) have round-tripped
through `GET /api/v1/incidents` since they shipped, fully tested server-side, with nothing in
the console reading either — an analyst opening a high-risk incident had no way to tell a
ticket may already exist for it before clicking "Create ticket" a second time, the exact
duplicate-ticket case `filedThisPass` above was written to guard against server-side, just not
visible from the UI. The incidents list (`web/console/src/pages/Incidents.tsx`) now shows a
note, next to the existing "overdue" one, whenever either timestamp is set, with a tooltip
naming which trigger fired and when. Deliberately worded "may already exist," not "was filed":
either trigger only attempts a ticket to destinations with `auto_file_ticket` enabled, so the
timestamp records that the trigger condition was met, not that a ticket destination existed or
that delivery to it succeeded — the Ticketing page shows each destination's own health
(`last_ok_at`/`last_error`), aggregated across everything ever sent to it, not a per-incident
record, so it cannot confirm this specific attempt either way; the tooltip says exactly that
rather than overclaiming what it can be checked against. Live-verified against a real running
server: an incident with both timestamps set showed the combined note with the correct
per-trigger wording in its tooltip.

A code-review pass on this console change caught that `risk_threshold_breached_at` was missing
from `correlateIncident`'s reopen handling in the store's own upsert:  the same query already
resets `sla_due_at` and clears `escalated_at` when a resolved incident's dedupe key reappears,
on the reasoning that a reopened incident is a new investigation, not a continuation of one
whose clock already ran out — but the identical case for `risk_threshold_breached_at` was never
added when that column shipped. Left as it was, `MarkRiskThresholdBreached`'s own `... is null`
idempotency guard would have permanently disarmed the risk-threshold trigger for that incident
id after its first reopen: the timestamp survives resolve, so a second breach, in a wholly
separate episode, would never re-arm it, and the new console note would point at a ticket
attempt from the earlier, already-closed investigation. Fixed by adding the same
`case when incidents.status = 'resolved' then null else ...` reset the other two columns
already had, and mutation-tested directly (`ReopeningClearsRiskThresholdBreach` in
`risk_ticket_threshold_test.go`): reverting the fix reproduces a stale timestamp and a
permanently-disarmed trigger on reopen, confirming the test depends on the fix rather than
passing regardless.

Two triggers, two actions now: `0046_escalation_contacts.sql` added
`tenants.escalation_contact_emails`, a tenant-named list (`EscalationContacts`/
`SetEscalationContacts`, `GET`/`PUT /api/v1/escalation-contacts`, admin-gated write and
audited the same way `privileged-users` already is) rather than a lookup against `users` --
a manager or an on-call rotation is frequently not a console user at all, the same reasoning
`0041_privileged_users.sql` gives for the identical shape. Both triggers notify it now:
`notifyEscalationContacts` (`internal/server/maintenance/escalation.go`) emails every
configured address on an SLA breach, alongside the assignee's own copy `notifyAssignee`
already sent, and on a risk-threshold breach, where it is the *only* recipient -- that
trigger has no per-incident assignee to fall back on, and a tenant-configured contact is not
the invented recipient `riskBreached`'s own comment used to refuse; it is named by the tenant
for exactly this purpose. The Ticketing page carries an "Escalation contacts" card (add/remove,
one email per row) next to the risk-threshold config it already had.

`[x]` for the hard-wired playbook pairs this product actually runs: SLA breach →
ticket + escalation contacts; risk-threshold breach → ticket + contacts; secret-shaped
match → ticket + inbox notice (`secret_ticket_at`, migration `0393_secret_ticket.sql`;
matched text never sent; email off until opted in; reopen clears the mark). A composable
rules engine and auto-quarantine remain unbuilt — that is a different product surface,
not unfinished wiring of these three pairs.

### User/entity behaviour analytics (UEBA)
`[x]` for explainable behaviour signals — not a year-trained model. Shipped factors:
first destination/channel, leaving list (+ file-hour / off-hours), privileged user
(+ off-hours / secret), fixed AI-prompt and destination bursts, and **per-actor rate
deviation** (`rate_deviation`): today's channel volume ≥ 3× that person's 14-day median
daily count (`store.ActorChannelRate`, wired in ingest). Thin history fails open.
A learned fleet baseline over a year of history remains deliberately out of this claim.


### Incident lifecycle with history
Added December 2026 (PRD 51, migration 0451). Statuses new, triaged, investigating, waiting,
escalated, resolved and closed. One server-side transition table governs the console, bulk
changes, SIEM inbound and tickets; a refused move answers with the moves allowed.
Reopening counts and is marked. Every transition is kept with actor and reason in an
append-only history. A closed false positive keeps its tuning note.

### Event envelope: correlation, severity, provenance
Added December 2026 (PRD 50, migration 0450). One correlation id per user action (the files
of one copy, one upload, one print job), severity, the source component, OS and provenance
on every event, carried to the console ("one of N events in this action"), CEF, Sentinel,
Splunk, LogScale, webhooks and the log lake.

### Repeat offenders, cross-channel chains, CERT-In report
Added December 2026 (PRD 4, 5, 49). Repeat offenders as a 10-point score factor, chains for
the same person or file across channels, unusual volume against each person's baseline
(indicators only; see [21-insider-risk-self-service.md](21-insider-risk-self-service.md)),
and a CERT-In report export on every incident with the 6-hour deadline shown.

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
