-- One indexed-repository read per workspace. Names only. The token is
-- sealed. A failed read keeps the previous names. This is not a copy of
-- the indexed files or of their embeddings.

create table indexed_source (
    tenant_id uuid primary key references tenants (id) on delete cascade,
    base_url text not null,
    token_sealed bytea not null,
    connected_at timestamptz not null,
    last_read_at timestamptz,
    last_error text not null default '',
    read_count integer not null default 0
);

alter table indexed_source enable row level security;
alter table indexed_source force row level security;

create policy tenant_isolation on indexed_source
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on indexed_source to dlp_app, dlp_system;

create table indexed_names (
    tenant_id uuid not null references tenants (id) on delete cascade,
    name text not null,
    read_at timestamptz not null,
    primary key (tenant_id, name),
    constraint indexed_names_len check (char_length(name) between 1 and 200)
);

alter table indexed_names enable row level security;
alter table indexed_names force row level security;

create policy tenant_isolation on indexed_names
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on indexed_names to dlp_app, dlp_system;
