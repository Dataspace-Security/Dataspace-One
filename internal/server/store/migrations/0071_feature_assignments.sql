-- Which groups or devices a tenant has switched a feature on for.
--
-- A tenant_entitlements row says a tenant may use a feature; a row here says it
-- has turned that feature on for one scope -- a device group or a single
-- device. scope and target_id name the thing; product and feature name what is
-- enabled. Tenant-scoped, so it carries tenant_id with the composite
-- UNIQUE (tenant_id, id) convention from 0001_core.sql and forces RLS.
--
-- target_id is text, not a uuid FK: it names either a device group or a device
-- depending on scope, and keeping it opaque avoids two nullable columns and a
-- pair of conditional foreign keys for one of two parents.
create table feature_assignments (
    id         uuid        primary key,
    tenant_id  uuid        not null references tenants (id) on delete cascade,
    scope      text        not null
        constraint feature_assignments_scope_check check (scope in ('group', 'device')),
    target_id  text        not null,
    product    text        not null
        constraint feature_assignments_product_check check (product in ('dlp', 'patcher')),
    feature    text        not null,
    enabled    boolean     not null default true,
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, product, scope, target_id, feature)
);
create index feature_assignments_tenant_idx on feature_assignments (tenant_id, product);

alter table feature_assignments enable row level security;
alter table feature_assignments force row level security;

create policy tenant_isolation on feature_assignments
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on feature_assignments to dlp_app, dlp_system;
