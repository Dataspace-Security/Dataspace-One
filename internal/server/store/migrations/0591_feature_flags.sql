-- Operator feature flags (PRD 23).
--
-- Not licence gating. An entitlement (0070) says what a customer has paid
-- for; a kill switch (0074) takes a paid feature away from everyone in an
-- emergency. A flag is how the operator dark-launches new code: the code
-- ships off (or on), and the operator turns it on for one tenant, then a few,
-- then everyone, without a release. The flag catalogue -- names, defaults,
-- descriptions -- lives in code (internal/server/flags); these tables hold
-- only the operator's overrides of the defaults.
--
-- feature_flags is deployment-wide, like feature_prices (0069): no tenant_id,
-- no row-level security, written by the system role (the platform console),
-- read by the app role. tenant_feature_flags is the per-tenant override and
-- follows the tenant isolation rules like every tenant table, so a tenant's
-- requests can read their own overrides and nobody else's.
create table feature_flags (
    flag       text        primary key check (flag ~ '^[a-z][a-z0-9_]{1,63}$'),
    enabled    boolean     not null,
    note       text        not null default '',
    updated_by text        not null default '',
    updated_at timestamptz not null default now()
);
grant select, insert, update, delete on feature_flags to dlp_system;
grant select on feature_flags to dlp_app;

create table tenant_feature_flags (
    tenant_id  uuid        not null references tenants (id) on delete cascade,
    flag       text        not null check (flag ~ '^[a-z][a-z0-9_]{1,63}$'),
    enabled    boolean     not null,
    note       text        not null default '',
    updated_by text        not null default '',
    updated_at timestamptz not null default now(),

    primary key (tenant_id, flag)
);

alter table tenant_feature_flags enable row level security;
alter table tenant_feature_flags force row level security;
create policy tenant_isolation on tenant_feature_flags
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());

-- The app role only reads: a tenant's own administrators cannot flip a flag
-- the operator owns, whatever role they hold.
grant select on tenant_feature_flags to dlp_app;
grant select, insert, update, delete on tenant_feature_flags to dlp_system;
