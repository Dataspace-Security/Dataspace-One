-- Workspace file keys for the encrypt verdict (internal/filecrypt): sealed
-- under the deployment key, delivered to the workspace's devices, newest is
-- current. Old keys stay so files encrypted under them still open.
create table tenant_file_keys (
    id uuid primary key,
    tenant_id uuid not null references tenants (id) on delete cascade,
    key_sealed bytea not null,
    created_at timestamptz not null default now(),
    created_by text not null default ''
);
create index tenant_file_keys_tenant on tenant_file_keys (tenant_id, created_at desc);

alter table tenant_file_keys enable row level security;
alter table tenant_file_keys force row level security;
create policy tenant_isolation on tenant_file_keys
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert on tenant_file_keys to dlp_app, dlp_system;

-- Encrypt verdicts carry what happened to the file.
alter table events add column if not exists encrypted_as text;
alter table events add column if not exists encrypt_error text;
alter table events_archive add column if not exists encrypted_as text;
alter table events_archive add column if not exists encrypt_error text;
