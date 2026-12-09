-- Patch scheduling and failure handling (PRD 10.3, 10.4, 22).
--
-- 1. Blackouts and holiday calendars. A blackout is a period in which no
--    install starts, for the whole workspace (group_id null) or one device
--    group, read in its own time zone. 'none' is one-off (a change freeze
--    from one local date-time to another); 'yearly' repeats the same local
--    month, day and time every year (a public holiday); 'weekly' repeats on
--    the listed days between two local times. A holiday is a blackout whose
--    kind is 'holiday' and which belongs to a named calendar, so a whole
--    country's list can be kept and read together.
create table patch_blackouts (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    group_id    uuid,
    name        text not null check (length(btrim(name)) between 1 and 120),
    kind        text not null default 'blackout' check (kind in ('blackout', 'holiday')),
    calendar    text not null default '' check (length(calendar) <= 120),
    timezone    text not null default 'UTC',
    recurrence  text not null default 'none' check (recurrence in ('none', 'yearly', 'weekly')),
    -- 'none' and 'yearly': local "YYYY-MM-DDTHH:MM" (the year is ignored
    -- for 'yearly'). 'weekly': empty.
    starts_local text not null default '',
    ends_local   text not null default '',
    -- 'weekly': the days and the local "HH:MM" span.
    days         jsonb not null default '[]',
    day_start    text not null default '',
    day_end      text not null default '',
    -- An emergency deployment does not wait for a blackout unless this is
    -- false (the default: a freeze is a freeze).
    allow_emergency boolean not null default false,
    created_by  text not null default '',
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now()
);

create index patch_blackouts_tenant_idx on patch_blackouts (tenant_id, group_id);

alter table patch_blackouts enable row level security;
alter table patch_blackouts force row level security;
create policy tenant_isolation on patch_blackouts
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_blackouts to dlp_app, dlp_system;

-- 2. Pre- and post-install scripts from the script library (0114). The
--    deployment names the script; the version and digest are pinned when
--    the deployment is created, so what an approver saw is what runs.
alter table patch_deployments
    add column pre_script_id        uuid,
    add column pre_script_version   int not null default 0,
    add column post_script_id       uuid,
    add column post_script_version  int not null default 0,
    add column script_timeout_seconds int not null default 0
        check (script_timeout_seconds between 0 and 3600);

-- 3. Failure handling. failure_class is failclass.Class; next_attempt_at
--    holds a retried target back for its backoff; a target that used its
--    retries, or failed in a family that is not retried, is dead-lettered
--    and waits in the console queue to be retried or abandoned. The script
--    results are the pre/post script outcomes the device reported.
alter table patch_targets
    add column failure_class    text not null default '',
    add column next_attempt_at  timestamptz,
    add column dead_lettered_at timestamptz,
    add column abandoned_at     timestamptz,
    add column abandoned_by     text not null default '',
    add column script_results   jsonb not null default '[]';

create index patch_targets_dead_letter_idx on patch_targets (tenant_id, dead_lettered_at)
    where dead_lettered_at is not null and abandoned_at is null;

-- 4. Emergency stop for one device. The workspace stop is
--    patch_install_halt (0372); the platform-wide one is the operator's
--    kill switch for product 'patcher', feature 'install' (0074).
create table patch_device_halts (
    tenant_id uuid not null references tenants (id) on delete cascade,
    device_id uuid not null,
    halted_at timestamptz not null default now(),
    halted_by text not null,
    reason    text not null,
    primary key (tenant_id, device_id)
);

alter table patch_device_halts enable row level security;
alter table patch_device_halts force row level security;
create policy tenant_isolation on patch_device_halts
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_device_halts to dlp_app, dlp_system;

-- 5. Diagnostics bundles. The agent seals the bundle to a key made for this
--    one request (an X25519 sealed box); the private half is kept here
--    sealed under the deployment's key encryption key. Opening it is a
--    permission (patch.diagnostics.read) and an audited act.
create table patch_diagnostics (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    device_id     uuid not null,
    deployment_id text not null default '',
    command_id    uuid,
    requested_by  text not null,
    reason        text not null,
    state         text not null default 'requested' check (state in ('requested', 'received', 'failed')),
    sealed_key    bytea not null,
    bundle        bytea,
    bundle_size   int not null default 0,
    error         text not null default '',
    created_at    timestamptz not null default now(),
    received_at   timestamptz
);

create index patch_diagnostics_device_idx on patch_diagnostics (tenant_id, device_id, created_at desc);

alter table patch_diagnostics enable row level security;
alter table patch_diagnostics force row level security;
create policy tenant_isolation on patch_diagnostics
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_diagnostics to dlp_app, dlp_system;
