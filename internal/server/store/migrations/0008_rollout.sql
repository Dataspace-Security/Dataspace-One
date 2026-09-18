-- Staged rollout and the kill switch. See docs/adr/0004-agent-safety.md §3 and §4.

-- Which ring a device sits in for staged delivery.
--
-- 0 is the internal/pilot ring and is only ever set by hand. 1..4 are derived
-- from a stable hash of the device id, so a device stays in the same ring
-- across every rollout -- the canary is the same hundred machines each time,
-- which is the only way a canary result means anything.
alter table devices add column rollout_ring smallint not null default 4
    constraint devices_rollout_ring_check check (rollout_ring between 0 and 4);
alter table devices add column ring_pinned boolean not null default false;
create index devices_ring_idx on devices (tenant_id, rollout_ring);

-- Health counters from the most recent heartbeat.
--
-- Stored on the device rather than as a time series: promotion decisions ask
-- "how is the fleet right now", and keeping a row per heartbeat per device
-- would be a second event firehose for a question that only needs the latest
-- value. Trend analysis, when it is needed, belongs with the event store.
alter table devices add column health_crashes bigint not null default 0;
alter table devices add column health_verdict_timeouts bigint not null default 0;
alter table devices add column health_rss_bytes bigint not null default 0;
alter table devices add column health_cpu_percent double precision not null default 0;
alter table devices add column health_spool_depth integer not null default 0;
alter table devices add column health_reported_at timestamptz;

-- A rollout is one bundle making its way through the rings.
create table policy_rollouts (
    id         uuid primary key,
    tenant_id  uuid not null references tenants (id) on delete cascade,
    bundle_id  uuid not null,
    -- The highest ring the bundle has reached. Devices in rings <= this get it.
    ring       smallint not null default 0
        constraint policy_rollouts_ring_check check (ring between 0 and 4),
    status     text not null default 'rolling'
        constraint policy_rollouts_status_check
            check (status in ('rolling', 'complete', 'halted', 'rolled_back')),
    -- Why a rollout stopped, in words an operator can act on.
    halt_reason text,

    started_at    timestamptz not null default now(),
    ring_entered_at timestamptz not null default now(),
    completed_at  timestamptz,
    -- Manual rollouts skip the soak timer; automatic ones do not.
    auto_promote  boolean not null default true,

    unique (tenant_id, id),
    unique (tenant_id, bundle_id),
    foreign key (tenant_id, bundle_id) references policy_bundles (tenant_id, id) on delete cascade
);
create index policy_rollouts_active_idx on policy_rollouts (tenant_id, status, ring);

alter table policy_rollouts enable row level security;
alter table policy_rollouts force row level security;
create policy tenant_isolation on policy_rollouts
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on policy_rollouts to dlp_app, dlp_system;

-- The kill switch.
--
-- Deliberately a tenant-level column rather than a policy or a bundle setting:
-- the whole point is that it works when policy distribution is the thing that
-- has gone wrong. Turning it on tells every agent to stop applying verdicts
-- while continuing to report, so visibility survives the incident that caused
-- it.
alter table tenants add column enforcement_disabled boolean not null default false;
alter table tenants add column enforcement_disabled_at timestamptz;
alter table tenants add column enforcement_disabled_reason text;
