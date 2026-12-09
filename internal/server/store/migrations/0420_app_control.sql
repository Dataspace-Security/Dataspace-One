-- App control: applications a tenant blocks (or, in audit mode, only
-- records) when they start. Matched on the endpoint by SHA-256 of the
-- executable, its full path (a glob), or its file name. Delivered in the
-- signed ops document while the app_control capability is on.
create table app_control_rules (
    id uuid primary key,
    tenant_id uuid not null references tenants (id) on delete cascade,
    match text not null check (match in ('sha256', 'path', 'name')),
    value text not null check (length(value) between 1 and 1024),
    note text not null default '',
    created_at timestamptz not null default now(),
    created_by text not null default '',
    unique (tenant_id, match, value)
);
create index app_control_rules_tenant on app_control_rules (tenant_id);

alter table app_control_rules enable row level security;
alter table app_control_rules force row level security;
create policy tenant_isolation on app_control_rules
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on app_control_rules to dlp_app, dlp_system;

alter table tenant_capabilities drop constraint tenant_capabilities_capability_check;
alter table tenant_capabilities add constraint tenant_capabilities_capability_check check (capability in (
    'device_isolation', 'file_retrieval', 'remote_connect', 'script.run', 'fim', 'app_control'));
