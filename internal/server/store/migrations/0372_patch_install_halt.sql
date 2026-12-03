-- One row per workspace while new patch installs are halted. No row means
-- installs proceed. An install already running is not cancelled by this
-- row; the dispatcher, a retry, and a new deployment all refuse to start
-- another one until the row is deleted.

create table patch_install_halt (
    tenant_id uuid primary key references tenants (id) on delete cascade,
    halted_at timestamptz not null,
    halted_by text not null,
    reason text not null
);

alter table patch_install_halt enable row level security;
alter table patch_install_halt force row level security;

create policy tenant_isolation on patch_install_halt
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_install_halt to dlp_app, dlp_system;
