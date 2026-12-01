-- 0314: patch_endpoint_history records every state transition the server
-- processes for an endpoint-target pair so the console can display a timeline
-- and export CSV.

create table patch_endpoint_history (
    id            uuid primary key default gen_random_uuid(),
    tenant_id     uuid not null references tenants (id) on delete cascade,
    endpoint_id   text not null,
    deployment_id text,
    package_id    text,
    state         text not null,
    exit_code     integer,
    detail        text,
    reported_at   timestamptz not null default now()
);

create index patch_endpoint_history_tenant_endpoint_time_idx
    on patch_endpoint_history (tenant_id, endpoint_id, reported_at desc);
create index patch_endpoint_history_deployment_idx
    on patch_endpoint_history (tenant_id, deployment_id);

alter table patch_endpoint_history enable row level security;
alter table patch_endpoint_history force row level security;

create policy tenant_isolation on patch_endpoint_history
    for all
    using (tenant_id = current_setting('app.tenant_id')::uuid)
    with check (tenant_id = current_setting('app.tenant_id')::uuid);

grant select, insert on patch_endpoint_history to dlp_app, dlp_system;
