-- Migration 0310: maintenance windows per group.
--
-- A maintenance window says when a device group (or the whole fleet when
-- group_id is null) may receive and install patches. The dispatcher consults
-- the effective window before assigning a target; the ticket carries the
-- window and the restart flag so the agent respects it even when offline.

create table patch_maintenance_windows (
    id               uuid primary key,
    tenant_id        uuid not null references tenants (id) on delete cascade,
    group_id         uuid,
    name             text not null,
    days             jsonb not null default '[]'::jsonb,
    window_start     text not null check (window_start ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    window_end       text not null check (window_end   ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    timezone         text not null default 'UTC',
    restart_allowed  boolean not null default true,
    created_by       text not null,
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now(),

    foreign key (tenant_id, group_id) references device_groups (tenant_id, id) on delete cascade
);

create index patch_maintenance_windows_tenant_group_idx
    on patch_maintenance_windows (tenant_id, group_id);

alter table patch_maintenance_windows enable row level security;
alter table patch_maintenance_windows force row level security;

drop policy if exists tenant_isolation on patch_maintenance_windows;
create policy tenant_isolation on patch_maintenance_windows
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_maintenance_windows to dlp_app, dlp_system;
