-- One secret-name read per workspace. The token is sealed. A failed
-- read keeps the previous names. This table does not store a secret value,
-- and nothing here rotates one.

create table secret_source (
    tenant_id uuid primary key references tenants (id) on delete cascade,
    base_url text not null,
    token_sealed bytea not null,
    connected_at timestamptz not null,
    last_read_at timestamptz,
    last_error text not null default '',
    read_count integer not null default 0
);

alter table secret_source enable row level security;
alter table secret_source force row level security;

create policy tenant_isolation on secret_source
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on secret_source to dlp_app, dlp_system;

create table secret_names (
    tenant_id uuid not null references tenants (id) on delete cascade,
    name text not null,
    read_at timestamptz not null,
    primary key (tenant_id, name),
    constraint secret_names_len check (char_length(name) between 1 and 200)
);

alter table secret_names enable row level security;
alter table secret_names force row level security;

create policy tenant_isolation on secret_names
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on secret_names to dlp_app, dlp_system;
