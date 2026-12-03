-- Names of cloud locations. Not the files in them.

create table saas_source (
    tenant_id uuid primary key references tenants (id) on delete cascade,
    base_url text not null,
    token_sealed bytea not null,
    connected_at timestamptz not null,
    last_read_at timestamptz,
    last_error text not null default '',
    read_count integer not null default 0
);

alter table saas_source enable row level security;
alter table saas_source force row level security;

create policy tenant_isolation on saas_source
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on saas_source to dlp_app, dlp_system;

create table saas_names (
    tenant_id uuid not null references tenants (id) on delete cascade,
    name text not null,
    read_at timestamptz not null,
    primary key (tenant_id, name),
    constraint saas_names_len check (char_length(name) between 1 and 200)
);

alter table saas_names enable row level security;
alter table saas_names force row level security;

create policy tenant_isolation on saas_names
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on saas_names to dlp_app, dlp_system;
