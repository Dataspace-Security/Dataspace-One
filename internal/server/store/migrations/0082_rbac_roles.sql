-- Fine-grained RBAC: tenant-defined named roles and their assignments.
--
-- A custom role is a named set of permissions that ADDS to a user's built-in
-- role (owner/admin/analyst/auditor, users.role); it can never remove access,
-- so a custom role cannot silently lift an existing guard. The reserved
-- built-in names are refused by the check below.
--
-- Permission strings are validated in Go against the catalogue
-- (internal/server/rbac), deliberately not in SQL, so changing the catalogue
-- never needs a migration. A stored string the catalogue no longer knows
-- resolves to deny.
--
-- Tenant-scoped with FORCED per-tenant RLS, like every tenant table.

create table rbac_roles (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    name        text not null check (name ~ '^[a-z][a-z0-9_-]{1,39}$'
                                     and name not in ('owner', 'admin', 'analyst', 'auditor')),
    description text not null default '',
    permissions text[] not null,
    created_by  uuid,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now(),

    primary key (tenant_id, name)
);

create table rbac_role_assignments (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    user_id     uuid not null,
    role_name   text not null,
    assigned_by uuid,
    assigned_at timestamptz not null default now(),

    primary key (tenant_id, user_id, role_name),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade,
    foreign key (tenant_id, role_name) references rbac_roles (tenant_id, name) on delete cascade
);

alter table rbac_roles enable row level security;
alter table rbac_roles force row level security;

create policy tenant_isolation on rbac_roles
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

alter table rbac_role_assignments enable row level security;
alter table rbac_role_assignments force row level security;

create policy tenant_isolation on rbac_role_assignments
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on rbac_roles, rbac_role_assignments to dlp_app, dlp_system;
