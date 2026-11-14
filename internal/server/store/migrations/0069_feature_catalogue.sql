-- The superadmin price catalogue: what each product's features cost.
--
-- # Not tenant-scoped
--
-- Prices are a property of the deployment, not of a tenant -- one superadmin
-- sets them and every workspace is billed against the same sheet. So, like
-- deployment_key (0020) and patch_signing_key (0068), this table has no
-- tenant_id and no row-level security. The system role writes it (the
-- superadmin console); the app role reads it (to price a tenant's selection).
--
-- price_paise is paise per endpoint per month. A feature flagged is_default is
-- included at no charge and priced 0 -- it is what every tenant of that
-- product gets before buying anything.
create table feature_prices (
    product     text        not null
        constraint feature_prices_product_check check (product in ('dlp', 'patcher')),
    feature     text        not null,
    price_paise bigint      not null default 0
        constraint feature_prices_price_check check (price_paise >= 0),
    is_default  boolean     not null default false,
    updated_at  timestamptz not null default now(),

    primary key (product, feature)
);

-- Grants follow 0020_deployment_key.sql: the superadmin writes through the
-- system role, the request path only reads.
grant select, insert, update, delete on feature_prices to dlp_system;
grant select on feature_prices to dlp_app;

-- Seed the catalogue. ON CONFLICT DO NOTHING so the migration is idempotent and
-- never overwrites a price a superadmin has since adjusted.
insert into feature_prices (product, feature, price_paise, is_default) values
    -- DLP defaults (included, free).
    ('dlp', 'core', 0, true),
    -- DLP paid features.
    ('dlp', 'ai_prompt', 2000, false),
    ('dlp', 'edm', 2000, false),
    ('dlp', 'siem', 1500, false),
    ('dlp', 'sso', 1000, false),
    ('dlp', 'ticketing', 1000, false),
    ('dlp', 'discovery', 1500, false),
    ('dlp', 'long_retention', 1000, false),
    -- Patcher defaults (included, free).
    ('patcher', 'inventory', 0, true),
    ('patcher', 'manual_approval', 0, true),
    ('patcher', 'windows', 0, true),
    -- Patcher paid features.
    ('patcher', 'staged_rollout', 1500, false),
    ('patcher', 'multi_os', 1500, false),
    ('patcher', 'auto_approve', 1000, false),
    ('patcher', 'compliance_reporting', 1000, false),
    ('patcher', 'airgap_multi_machine', 1000, false)
on conflict (product, feature) do nothing;
