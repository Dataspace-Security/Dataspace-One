-- PRD 45: platform -> partner -> customer organisation -> workspace. An
-- organisation groups a customer's workspaces (each still its own tenant,
-- with its own row-level security). A workspace belongs to at most one.
-- Each workspace sees only its own organisation's row; only the system role
-- reads or writes across them, after the API has checked who is asking.
create table organizations (
    id uuid primary key,
    name text not null check (char_length(name) between 1 and 120),
    created_at timestamptz not null,
    created_by text not null default '' check (char_length(created_by) <= 320)
);

alter table tenants add column organization_id uuid references organizations (id) on delete set null;
create index tenants_organization on tenants (organization_id) where organization_id is not null;

alter table organizations enable row level security;
alter table organizations force row level security;
create policy tenant_isolation on organizations
    using (id = (select t.organization_id from tenants t where t.id = app_current_tenant()))
    with check (id = (select t.organization_id from tenants t where t.id = app_current_tenant()));

grant select, insert, update, delete on organizations to dlp_app, dlp_system;
