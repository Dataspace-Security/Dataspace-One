-- One registry or Kubernetes API per workspace, and the image names the
-- last read returned. The token is sealed. A read replaces the previous
-- names; a failed read does not. There is no SSH and no pod exec.

create table image_source (
    tenant_id uuid primary key references tenants (id) on delete cascade,
    kind text not null,
    base_url text not null,
    token_sealed bytea not null,
    connected_at timestamptz not null,
    last_read_at timestamptz,
    last_error text not null default '',
    read_count integer not null default 0,
    constraint image_source_kind check (kind in ('registry', 'kubernetes'))
);

alter table image_source enable row level security;
alter table image_source force row level security;

create policy tenant_isolation on image_source
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on image_source to dlp_app, dlp_system;

create table image_names (
    tenant_id uuid not null references tenants (id) on delete cascade,
    name text not null,
    read_at timestamptz not null,
    primary key (tenant_id, name),
    constraint image_names_name_len check (char_length(name) between 1 and 200)
);

alter table image_names enable row level security;
alter table image_names force row level security;

create policy tenant_isolation on image_names
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on image_names to dlp_app, dlp_system;
