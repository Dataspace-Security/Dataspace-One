-- Auto-file a ticket when an incident breaches its SLA.
--
-- docs/features/05-incident-response-risk.md's own SOAR-playbooks entry names
-- "an incident just breached its SLA" as the first rule such an engine would
-- need, and says the escalation sweep (0035_incident_sla.sql) is the trigger
-- to hang it off first, since it already runs on a schedule and already marks
-- each incident exactly once (`escalated_at is null` in
-- EscalateOverdueIncidents). This is that first, narrow rule -- not a general
-- rules engine, one destination-level toggle riding the same escalation
-- event that already emails the assignee.
--
-- Per destination, not per tenant: a tenant with a Jira destination for
-- customer-facing incidents and a ServiceNow destination for internal ones
-- should be able to auto-file to one without the other silently also firing.

alter table ticketing_destinations
    add column auto_file_ticket boolean not null default false;
