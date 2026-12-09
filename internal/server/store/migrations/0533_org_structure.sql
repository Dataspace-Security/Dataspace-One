-- PRD 15: business units, departments and locations as first-class tenant
-- structure. One table for the three kinds, because they share every rule
-- (a name unique within its kind, an optional code, an optional parent) and
-- differ only in which column a device or person points at.
--
-- A department may sit under a business unit (parent_id); a location and a
-- business unit have no parent. Deleting a unit clears the assignment on
-- devices and people (set null), never deletes them.
--
-- Department can also come from the identity provider: SCIM's enterprise
-- extension and the LDAP sign-in's department attribute name it, and the
-- server finds-or-creates the department of that name (source 'directory').

create table org_units (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    id         uuid not null,
    kind       text not null check (kind in ('business_unit', 'department', 'location')),
    name       text not null check (char_length(btrim(name)) between 1 and 120),
    code       text not null default '' check (char_length(code) <= 40),
    parent_id  uuid,
    source     text not null default 'console' check (source in ('console', 'directory')),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),
    primary key (tenant_id, id),
    constraint org_units_parent_kind check (parent_id is null or kind = 'department'),
    foreign key (tenant_id, parent_id) references org_units (tenant_id, id) on delete set null (parent_id)
);

create unique index org_units_name_idx on org_units (tenant_id, kind, lower(name));

alter table org_units enable row level security;
alter table org_units force row level security;
create policy tenant_isolation on org_units
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on org_units to dlp_app, dlp_system;

alter table devices
    add column business_unit_id uuid,
    add column department_id    uuid,
    add column location_id      uuid,
    add constraint devices_business_unit_fk foreign key (tenant_id, business_unit_id)
        references org_units (tenant_id, id) on delete set null (business_unit_id),
    add constraint devices_department_fk foreign key (tenant_id, department_id)
        references org_units (tenant_id, id) on delete set null (department_id),
    add constraint devices_location_fk foreign key (tenant_id, location_id)
        references org_units (tenant_id, id) on delete set null (location_id);

alter table users
    add column business_unit_id uuid,
    add column department_id    uuid,
    add column location_id      uuid,
    add constraint users_business_unit_fk foreign key (tenant_id, business_unit_id)
        references org_units (tenant_id, id) on delete set null (business_unit_id),
    add constraint users_department_fk foreign key (tenant_id, department_id)
        references org_units (tenant_id, id) on delete set null (department_id),
    add constraint users_location_fk foreign key (tenant_id, location_id)
        references org_units (tenant_id, id) on delete set null (location_id);

create index devices_department_idx on devices (tenant_id, department_id) where department_id is not null;
create index devices_business_unit_idx on devices (tenant_id, business_unit_id) where business_unit_id is not null;
create index devices_location_idx on devices (tenant_id, location_id) where location_id is not null;
