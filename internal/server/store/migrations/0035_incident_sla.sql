-- SLA timers and escalation for incidents, beyond the triage status field
-- docs/features/05-incident-response-risk.md's "Case management" gap
-- described: who owns this, by when, and what happens if nobody acts. The
-- "who owns this" half (assignment) already shipped; this is the "by when"
-- and "what happens if nobody acts" half.
--
-- Both columns are nullable and existing rows are left untouched on
-- purpose: backfilling sla_due_at for every open incident at deploy time
-- would make a pile of long-open incidents instantly "overdue" the moment
-- this migration runs, which is a false signal, not a real one -- the SLA
-- clock only means something for incidents it was actually set on. A null
-- sla_due_at also naturally excludes a row from the escalation sweep's
-- `sla_due_at < now()` comparison with no extra guard needed.
alter table incidents add column sla_due_at timestamptz;
alter table incidents add column escalated_at timestamptz;

-- The escalation sweep's own query (internal/server/store/incidents.go's
-- EscalateOverdueIncidents): unescalated, still-open incidents ordered by
-- due time. Partial on the same predicate the sweep filters by, so the
-- index stays small and untouched by the (large, ever-growing) population
-- of already-resolved or already-escalated incidents.
create index incidents_sla_sweep_idx on incidents (sla_due_at)
    where escalated_at is null and status <> 'resolved';
