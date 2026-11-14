-- Trusted patch-bundle signing keys, per tenant.
--
-- A .pmb bundle is Ed25519-signed by an acquisition host (the connected
-- downloader in the hosted service, or the on-prem acquisition role). Intake
-- (internal/server/patch/intakefile.go) accepts a bundle only when its
-- manifest key_id names an ACTIVE key registered here for that tenant and the
-- key is allowed to sign for the manifest's source. The legacy file-watching
-- intake kept this set in a config file plus signed trust documents; those
-- (and key rotation by trust document) stay behind the dssone_patch_legacy
-- tag. Owner/admin register and retire keys through the console API.
--
-- Tenant-scoped with FORCED per-tenant RLS, like every patch_* table
-- (0064_patch_intake.sql).

create table patch_trusted_keys (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    -- manifest.KeyID of the public key: "ed25519:" + 16 hex chars.
    key_id      text not null,
    -- The public key as manifest.EncodePublic writes it (PEM).
    public_key  text not null,
    -- Sources this key may sign for; ["*"] = any.
    sources     jsonb not null default '["*"]',
    status      text not null default 'active' check (status in ('active', 'retired')),
    created_by  text not null default '',
    created_at  timestamptz not null default now(),
    retired_at  timestamptz,

    primary key (tenant_id, key_id)
);

alter table patch_trusted_keys enable row level security;
alter table patch_trusted_keys force row level security;

create policy tenant_isolation on patch_trusted_keys
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_trusted_keys to dlp_app, dlp_system;
