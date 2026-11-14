-- SCIM 2.0 Groups (RFC 7643 section 4.2), per tenant.
--
-- An identity provider pushes its groups here and the console maps them to
-- roles. A group may carry a built-in role (role) and/or the name of a
-- tenant-defined RBAC role (rbac_role, 0082). Membership changes recompute
-- the member's users.role as the highest-ranking role among their groups
-- (store.RecomputeRoleFromGroups). owner is never grantable by a group: the
-- check below refuses it, and the store never promotes to owner.
--
-- rbac_role is a plain name, not a foreign key: 0082 is a later migration and
-- the name is resolved (and a dangling one ignored, i.e. denied) in Go.
--
-- Tenant-scoped with FORCED per-tenant RLS, like every tenant table.

create table scim_groups (
    tenant_id    uuid not null references tenants (id) on delete cascade,
    id           uuid not null,
    display_name text not null check (char_length(display_name) between 1 and 200),
    external_id  text,
    role         text check (role in ('admin', 'analyst', 'auditor')),
    rbac_role    text,
    created_at   timestamptz not null default now(),
    removed_at   timestamptz,

    primary key (tenant_id, id)
);

create unique index scim_groups_display_name_idx
    on scim_groups (tenant_id, lower(display_name))
    where removed_at is null;

create table scim_group_members (
    tenant_id uuid not null references tenants (id) on delete cascade,
    group_id  uuid not null,
    user_id   uuid not null,
    added_at  timestamptz not null default now(),

    primary key (tenant_id, group_id, user_id),
    foreign key (tenant_id, group_id) references scim_groups (tenant_id, id) on delete cascade,
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade
);

create index scim_group_members_user_idx on scim_group_members (tenant_id, user_id);

alter table scim_groups enable row level security;
alter table scim_groups force row level security;

create policy tenant_isolation on scim_groups
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

alter table scim_group_members enable row level security;
alter table scim_group_members force row level security;

create policy tenant_isolation on scim_group_members
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on scim_groups, scim_group_members to dlp_app, dlp_system;
