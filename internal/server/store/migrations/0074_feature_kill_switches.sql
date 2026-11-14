-- The global kill switch: a platform-wide force-disable for a feature or an
-- entire product.
--
-- # What it does
--
-- A row here turns a feature (or, with the sentinel feature '*', a whole
-- product) off everywhere, overriding every tenant's entitlement and every
-- feature assignment. It mirrors the enforcement kill switch the fleet already
-- has (ADR-0004), but at feature/product granularity and as a platform act:
-- the superadmin, not a tenant, flips it, and a tenant sees the feature read as
-- off in GET /api/v1/account. It is the lever for "disable SIEM export across
-- the whole deployment while we investigate", without touching what any tenant
-- bought.
--
-- # Not tenant-scoped
--
-- Like deployment_key (0020), patch_signing_key (0068) and feature_prices
-- (0069), this is a property of the deployment, not of a tenant: no tenant_id,
-- no row-level security, and deliberately absent from tenantScopedTables in
-- isolation_test.go.
--
-- # Grants
--
-- Unlike the append-only audit table, a kill switch is meant to be lifted, so
-- the system role may insert, update and delete; the app role only reads (to
-- apply the override on the request path). Same column/grant discipline as
-- feature_prices (0069).
create table feature_kill_switches (
    product    text        not null
        constraint feature_kill_switches_product_check check (product in ('dlp', 'patcher')),
    -- A specific feature name, or the sentinel '*' to kill the whole product.
    feature    text        not null,
    reason     text,
    created_at timestamptz not null default now(),

    primary key (product, feature)
);

grant select, insert, update, delete on feature_kill_switches to dlp_system;
grant select on feature_kill_switches to dlp_app;
