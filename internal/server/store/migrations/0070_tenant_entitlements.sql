-- What a tenant is entitled to, per product: the features it bought, the seats
-- it bought them for, its billing cycle, and any change waiting for the period
-- to end.
--
-- One row per (tenant, product). allowed_features is the set the tenant may
-- use; seats is how many endpoints it paid for; pending holds a selection that
-- applies at period end, the same shape downgrades take on tenants in
-- 0054_billing. Tenant-scoped, so it carries tenant_id with the composite
-- UNIQUE (tenant_id, id) convention from 0001_core.sql and forces RLS.
create table tenant_entitlements (
    id               uuid        primary key,
    tenant_id        uuid        not null references tenants (id) on delete cascade,
    product          text        not null
        constraint tenant_entitlements_product_check check (product in ('dlp', 'patcher')),
    allowed_features text[]      not null default '{}',
    seats            integer     not null default 0
        constraint tenant_entitlements_seats_check check (seats >= 0),
    cycle            text        not null default 'monthly'
        constraint tenant_entitlements_cycle_check check (cycle in ('monthly', 'yearly')),
    expires_at       timestamptz,
    pending          jsonb       not null default '{}',
    updated_at       timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, product)
);
create index tenant_entitlements_tenant_idx on tenant_entitlements (tenant_id);

alter table tenant_entitlements enable row level security;
alter table tenant_entitlements force row level security;

create policy tenant_isolation on tenant_entitlements
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on tenant_entitlements to dlp_app, dlp_system;
