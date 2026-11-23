-- When a rollout may widen on its own.
--
-- A bundle that soaks clean in the pilot ring at 02:00 and widens to the
-- canary at 02:30, the early ring at 03:00 and half the fleet by dawn has
-- reached thousands of machines while nobody who could halt it was awake.
-- A promotion window confines automatic promotion to hours when someone is
-- watching (by default weekdays 10:00-16:00 in the tenant's timezone); a
-- freeze stops it altogether until a date (a quarter-end close, an exam
-- week, a change freeze).
--
-- Neither stops a publish -- a new bundle still enters the pilot ring, which
-- is chosen by hand -- nor a person: promoting by hand outside the window is
-- the operator deciding they are the one watching, and is audited as such.
-- An emergency-speed rollout ignores both; that is what it is for.
--
-- One row per tenant, absent until configured; no row means no window
-- (promote whenever the gates pass), which is how every tenant behaved
-- before this table.
create table rollout_windows (
    tenant_id     uuid primary key references tenants (id) on delete cascade,
    enabled       boolean not null default false,
    -- Minutes after local midnight, [start, end). Same shape as the working
    -- week on tenants (0014), including the Monday=bit 0 day mask.
    start_minute  integer not null default 600
        constraint rollout_windows_start_check check (start_minute between 0 and 1439),
    end_minute    integer not null default 960
        constraint rollout_windows_end_check check (end_minute between 1 and 1440),
    days          integer not null default 31
        constraint rollout_windows_days_check check (days between 1 and 127),
    timezone      text    not null default 'UTC',
    freeze_until  timestamptz,
    freeze_reason text
        constraint rollout_windows_freeze_reason_length check (char_length(freeze_reason) <= 500),
    updated_by    uuid,
    updated_at    timestamptz not null default now(),

    constraint rollout_windows_order check (start_minute < end_minute)
);

alter table rollout_windows enable row level security;
alter table rollout_windows force row level security;

create policy tenant_isolation on rollout_windows
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on rollout_windows to dlp_app, dlp_system;
