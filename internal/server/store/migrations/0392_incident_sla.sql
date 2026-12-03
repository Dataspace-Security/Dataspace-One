-- Hours before an incident is overdue, by severity. No row means the defaults.

create table incident_sla (
    tenant_id uuid primary key references tenants (id) on delete cascade,
    high_hours integer not null,
    medium_hours integer not null,
    low_hours integer not null,
    constraint incident_sla_range check (
        high_hours between 1 and 720
        and medium_hours between 1 and 720
        and low_hours between 1 and 720
    )
);

alter table incident_sla enable row level security;
alter table incident_sla force row level security;

create policy tenant_isolation on incident_sla
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on incident_sla to dlp_app, dlp_system;
