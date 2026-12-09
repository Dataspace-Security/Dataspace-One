-- PRD 33: cloud and directory sources for discovery. One read-only
-- connection per kind per workspace: Entra ID devices, Azure VMs, AWS EC2,
-- GCP Compute. config holds the non-secret settings (directory and client
-- ids, regions, projects); the credential is sealed with the workspace key
-- and never returned.
create table discovery_sources (
    tenant_id uuid not null references tenants (id) on delete cascade,
    kind text not null check (kind in ('entra', 'azure', 'aws', 'gcp')),
    config jsonb not null default '{}',
    secret_sealed bytea not null,
    connected_at timestamptz not null,
    connected_by uuid,
    last_read_at timestamptz,
    last_error text not null default '' check (char_length(last_error) <= 500),
    read_count integer not null default 0,
    primary key (tenant_id, kind)
);

alter table discovery_sources enable row level security;
alter table discovery_sources force row level security;

create policy tenant_isolation on discovery_sources
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on discovery_sources to dlp_app, dlp_system;
