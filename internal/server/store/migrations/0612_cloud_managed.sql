-- PRD 7.18 provider-managed updates: managed databases and managed
-- Kubernetes read through the discovery sources' credentials, with their
-- versions and pending maintenance. Shown as provider-managed updates,
-- never as endpoint packages. An "apply now" is a request that a second
-- person approves before the provider is asked.

create table cloud_managed_services (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    provider    text not null check (provider in ('aws', 'azure', 'gcp')),
    resource_id text not null check (char_length(resource_id) between 1 and 600),
    kind        text not null check (kind in ('rds', 'eks', 'azure_sql', 'aks', 'cloud_sql', 'gke')),
    name        text not null,
    region      text not null default '',
    data        jsonb not null,
    read_at     timestamptz not null,
    primary key (tenant_id, provider, resource_id)
);

alter table cloud_managed_services enable row level security;
alter table cloud_managed_services force row level security;
create policy tenant_isolation on cloud_managed_services
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on cloud_managed_services to dlp_app, dlp_system;

create table cloud_maintenance_requests (
    tenant_id       uuid not null references tenants (id) on delete cascade,
    id              uuid not null,
    provider        text not null,
    resource_id     text not null,
    action          text not null check (char_length(action) between 1 and 100),
    service         jsonb not null,
    reason          text not null check (char_length(btrim(reason)) between 10 and 1000),
    state           text not null check (state in ('pending', 'applied', 'failed', 'rejected')),
    requested_by    uuid not null,
    requested_email text not null default '',
    decided_by      uuid,
    decided_email   text not null default '',
    result          text not null default '' check (char_length(result) <= 500),
    created_at      timestamptz not null default now(),
    decided_at      timestamptz,
    primary key (tenant_id, id),
    constraint cloud_maintenance_second_person check (decided_by is null or decided_by <> requested_by)
);
create unique index cloud_maintenance_pending_idx on cloud_maintenance_requests (tenant_id, provider, resource_id, action)
    where state = 'pending';

alter table cloud_maintenance_requests enable row level security;
alter table cloud_maintenance_requests force row level security;
create policy tenant_isolation on cloud_maintenance_requests
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on cloud_maintenance_requests to dlp_app, dlp_system;
