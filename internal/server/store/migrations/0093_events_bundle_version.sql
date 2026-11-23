-- Which bundle version decided each event, and which one opened each incident.
--
-- A rollout is promoted ring by ring. Until now the only evidence for
-- promotion was agent health: crashes, verdict timeouts, memory, CPU. A bundle
-- that is perfectly healthy and blocks every spreadsheet in the finance team
-- passed every gate. The policy-impact gate compares what devices on the new
-- version are doing (block and warn rates, overrides, new incidents) with
-- what the same ring did on the version before, so every event needs to say
-- which version judged it.
--
-- events.bundle_version: reported by the agent (protocol.AgentInfo). For an
--   agent too old to report it, ingest falls back to the version the device
--   last said it held. That is close but not exact (an event spooled before
--   an update is credited to the newer version). Null when neither is known.
-- incidents.opened_bundle_version: the version of the event that created the
--   incident. Written once; a reopen does not change it.
alter table events add column bundle_version bigint;
alter table incidents add column opened_bundle_version bigint;

-- The impact query: one tenant, one version, a time window.
create index events_bundle_version_idx on events (tenant_id, bundle_version, occurred_at)
    where bundle_version is not null;
create index incidents_opened_bundle_version_idx on incidents (tenant_id, opened_bundle_version)
    where opened_bundle_version is not null;
