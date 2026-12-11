-- The full activity log (docs/design/ACTIVITY_LOG.md), the parts that live in
-- Postgres. The records themselves are archived in object storage, not here.

-- Phase 0: per device, UTC day and channel, what the agent's decision loop
-- evaluated and what became of it. Accumulated from the deltas each heartbeat
-- carries (protocol.Health.ActivityCounts), so a restart loses nothing it had
-- already reported.
create table device_activity_daily (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    device_id     uuid not null,
    day           date not null,
    channel       text not null check (char_length(channel) between 1 and 64),
    evaluated     bigint not null default 0,
    reported      bigint not null default 0,
    not_inspected bigint not null default 0,
    excluded      bigint not null default 0,
    updated_at    timestamptz not null default now(),
    primary key (tenant_id, device_id, day, channel)
);

alter table device_activity_daily enable row level security;
alter table device_activity_daily force row level security;
create policy tenant_isolation on device_activity_daily
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on device_activity_daily to dlp_app, dlp_system;

-- Daily receipts: the device's own statement of how many activity records it
-- holds for a completed day and their digest (protocol.ActivityDigest),
-- chained to its previous receipt. The first receipt for a day stands; a
-- later one that disagrees is counted in conflicts and never replaces it, so
-- a device that edits its history cannot rewrite what it said.
create table activity_receipts (
    tenant_id    uuid not null references tenants (id) on delete cascade,
    device_id    uuid not null,
    day          date not null,
    record_count bigint not null check (record_count >= 0),
    sha256       text not null check (sha256 ~ '^[0-9a-f]{64}$'),
    prev_sha256  text not null default '' check (prev_sha256 = '' or prev_sha256 ~ '^[0-9a-f]{64}$'),
    received_at  timestamptz not null default now(),
    conflicts    integer not null default 0,
    primary key (tenant_id, device_id, day)
);

alter table activity_receipts enable row level security;
alter table activity_receipts force row level security;
create policy tenant_isolation on activity_receipts
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on activity_receipts to dlp_app, dlp_system;

-- How long archived activity is kept. A year by default: the product owner's
-- requirement is every activity, and its evidence, for one year.
alter table retention_settings
    add column activity_days integer not null default 365
        constraint retention_activity_days_range check (activity_days between 30 and 3650);
