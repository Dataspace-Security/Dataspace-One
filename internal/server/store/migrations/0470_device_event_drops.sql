-- PRD Rule 3 / Part L: an endpoint's offline buffer keeps at least seven days
-- of events or 500 MB, and when it has to lose something it says so.
--
-- devices.health_events_dropped (0026) has long carried the running total of
-- events an endpoint discarded. This is the record behind it: one row per
-- heartbeat that reported a loss, with why the events were lost (evicted at
-- the size cap, refused because the spool was full of evidence, unreadable,
-- unwritable), how important they were (low telemetry .. critical), and the
-- span of time they covered. The agent keeps its report in a ledger on disk
-- until a heartbeat carrying it is acknowledged (internal/agent/spool), so a
-- loss is reported once it reaches the server, whatever restarts in between.
--
-- A heartbeat whose answer is lost is sent again with the same report, so a
-- loss can be recorded twice; never not at all. Counts and times only: no
-- paths, users or content.
create table device_event_drops (
    id          uuid primary key default gen_random_uuid(),
    tenant_id   uuid not null references tenants (id) on delete cascade,
    device_id   uuid not null,
    reported_at timestamptz not null,
    dropped     integer not null check (dropped > 0),
    by_reason   jsonb not null default '{}'::jsonb,
    by_priority jsonb not null default '{}'::jsonb,
    oldest_at   timestamptz,
    newest_at   timestamptz,
    since       timestamptz,
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

create index device_event_drops_device on device_event_drops (tenant_id, device_id, reported_at desc);

alter table device_event_drops enable row level security;
alter table device_event_drops force row level security;

create policy tenant_isolation on device_event_drops
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on device_event_drops to dlp_app, dlp_system;
