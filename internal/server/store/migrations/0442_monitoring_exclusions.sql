-- PRD 38: what the workspace's agents must not watch at all -- folders,
-- sites (banking, health portals) and weekly windows (breaks). Stored as
-- the policy.MonitoringScope document the bundle carries, already
-- normalised by the API (policy.MonitoringScope.Normalise); the size check
-- is a backstop against a document no console would write.

alter table tenant_privacy_settings
    add column monitoring_exclusions jsonb not null default '{}'::jsonb
        constraint tenant_privacy_monitoring_size check (octet_length(monitoring_exclusions::text) <= 32768);
