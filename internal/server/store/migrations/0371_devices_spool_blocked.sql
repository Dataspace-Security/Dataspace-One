-- devices.health_spool_blocked: the agent refused its last event because the
-- spool was full of events that must not be dropped. Distinct from
-- health_events_dropped, which counts telemetry already thrown away to make
-- room. A blocked spool still holds every event it accepted. Cleared on a
-- later heartbeat whose append succeeded.

alter table devices add column health_spool_blocked boolean not null default false;
