-- One row per device check-in that is worth keeping: the time, the agent
-- version, and the policy bundle version. A beat that repeats the same
-- versions inside an hour does not add a row. Rows older than the tenant's
-- event window are deleted by the retention sweep.

create table device_checkins (
    tenant_id uuid not null references tenants (id) on delete cascade,
    device_id uuid not null references devices (id) on delete cascade,
    seen_at timestamptz not null,
    agent_version text not null,
    bundle_version bigint not null,
    primary key (tenant_id, device_id, seen_at)
);

alter table device_checkins enable row level security;
alter table device_checkins force row level security;

create policy tenant_isolation on device_checkins
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on device_checkins to dlp_app, dlp_system;
