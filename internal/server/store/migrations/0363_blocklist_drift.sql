-- A blocked package is not dispatched and is not installed from a ticket
-- the device already holds. Rollback stays allowed: that is how the
-- package is removed. auto_repair is off until an operator turns it on.
-- unverified_after_hours is what the settings writer already stores.

alter table patch_settings
    add column if not exists unverified_after_hours integer not null default 6
        check (unverified_after_hours between 1 and 720),
    add column if not exists auto_repair boolean not null default false;

create table if not exists patch_blocklist (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    package_id text not null,
    reason     text not null,
    created_by text not null,
    created_at timestamptz not null default now(),
    primary key (tenant_id, package_id)
);

alter table patch_blocklist enable row level security;
alter table patch_blocklist force row level security;

drop policy if exists tenant_isolation on patch_blocklist;
create policy tenant_isolation on patch_blocklist
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_blocklist to dlp_app, dlp_system;
