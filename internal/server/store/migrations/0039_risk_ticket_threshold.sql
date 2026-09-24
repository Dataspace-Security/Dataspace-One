-- Risk-score-crossing-a-threshold trigger for the SOAR-playbooks gap
-- (docs/features/05-incident-response-risk.md) -- the second trigger, next
-- to SLA breach, for the one action this product already knows how to take:
-- file a ticket to every enabled, auto_file_ticket destination
-- (0037_ticketing_auto_file.sql).
--
-- risk_ticket_threshold is nullable: null means the tenant has not opted
-- in. risk.Score's own doc comment states the range explicitly ("computes a
-- score in [0, 100]"), enforced at the store layer alongside this column,
-- not by a CHECK constraint -- the same choice 0035_incident_sla.sql's own
-- comment already explains for sla_due_at: validating in Go lets the error
-- name the field, not just "constraint violated."
alter table tenants add column risk_ticket_threshold integer;

-- Exactly-once marker, the same shape escalated_at already has on this
-- table (0035_incident_sla.sql): set once by the sweep the first time an
-- incident's risk score reaches the configured threshold, so a ticket is
-- filed once per breach, not once per sweep interval for as long as the
-- score stays high. Nullable and left untouched on existing rows for the
-- same reason sla_due_at was: backfilling this at deploy time would treat
-- every already-high-scoring open incident as a fresh breach the moment
-- this migration runs.
alter table incidents add column risk_threshold_breached_at timestamptz;
