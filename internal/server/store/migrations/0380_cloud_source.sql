-- One cloud API per workspace, and the managed-service names the last
-- read returned. The token is sealed. A read replaces the previous names.
-- This is not a package install.

create table cloud_source (
    tenant_id uuid primary key references tenants (id) on delete cascade,
    kind text not null,
    base_url text not null,
    token_sealed bytea not null,
    connected_at timestamptz not null,
    last_read_at timestamptz,
    last_error text not null default '',
    read_count integer not null default 0,
    constraint cloud_source_kind check (kind in ('database', 'kubernetes'))
);

alter table cloud_source enable row level security;
alter table cloud_source force row level security;

create policy tenant_isolation on cloud_source
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on cloud_source to dlp_app, dlp_system;

create table cloud_names (
    tenant_id uuid not null references tenants (id) on delete cascade,
    name text not null,
    read_at timestamptz not null,
    primary key (tenant_id, name),
    constraint cloud_names_name_len check (char_length(name) between 1 and 200)
);

alter table cloud_names enable row level security;
alter table cloud_names force row level security;

create policy tenant_isolation on cloud_names
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on cloud_names to dlp_app, dlp_system;
