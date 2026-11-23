-- Coverage gaps: devices that are enrolled and reporting but not covered the
-- way the console would otherwise suggest.
--
-- The facts behind a gap were already reported and stored -- extension_ok,
-- shim health, user mode, insecure transport, a refused content pack, the
-- last check-in -- and each was shown somewhere on the Devices page. What was
-- missing was the derived answer ("this device has a gap, and here is what to
-- do") and anybody being told when a device developed one. The derivation is
-- in Go (internal/server/coverage); this migration adds the one tenant
-- setting it reads and the state the alert sweep needs to tell a device that
-- newly developed a gap from one that has had it all week.

-- One row per tenant, absent until configured; no row means the defaults.
create table coverage_settings (
    tenant_id    uuid primary key references tenants (id) on delete cascade,
    -- A device silent for longer than this has a gap. A day by default: the
    -- agent heartbeats every thirty seconds, and a laptop shut for a weekend
    -- is the case the setting exists to let a tenant allow for.
    silent_hours integer not null default 24
        constraint coverage_settings_silent_hours_check check (silent_hours between 1 and 720),
    updated_by   uuid,
    updated_at   timestamptz not null default now()
);

alter table coverage_settings enable row level security;
alter table coverage_settings force row level security;

create policy tenant_isolation on coverage_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on coverage_settings to dlp_app, dlp_system;

-- What the alert sweep last saw on each device, so a notification goes out
-- when a device newly develops a gap and not on every pass while it has one.
--
-- gaps is the set of gap kinds present at the last sweep; gap_since is when
-- the current unbroken run of gaps began (null while there are none).
-- notified_at is when the tenant was last told about this device. The sweep
-- waits until a gap has lasted one full pass before telling anyone (a device
-- whose extension restarts is not news) and then not again for a day (a
-- device that flaps between gap and no gap is one notice, not one per flap).
create table device_coverage_alerts (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    device_id   uuid not null,
    gaps        text[] not null default '{}',
    gap_since   timestamptz,
    notified_at timestamptz,
    updated_at  timestamptz not null default now(),

    primary key (tenant_id, device_id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

alter table device_coverage_alerts enable row level security;
alter table device_coverage_alerts force row level security;

create policy tenant_isolation on device_coverage_alerts
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on device_coverage_alerts to dlp_app, dlp_system;

-- The notification kind (internal/server/notify Kind). The preference check
-- lists the same vocabulary as the Go catalogue.
alter table notification_preferences drop constraint notification_preferences_kind_check;
alter table notification_preferences add constraint notification_preferences_kind_check check (kind in (
    'incident.assigned', 'incident.critical', 'incident.high',
    'approval.requested', 'incident.overdue', 'rollout.halted',
    'enforcement.disabled', 'weekly.summary',
    'breakglass.activated', 'breakglass.ended',
    'device.coverage_gap'));
