-- G-104: First-owner bootstrap setup code
-- Adds a one-time setup code to the tenant row so the first local admin can
-- be created during on-prem bootstrap.

alter table tenants
    add column if not exists setup_code_hash bytea,
    add column if not exists setup_expires_at timestamptz,
    add column if not exists setup_used_at timestamptz;

comment on column tenants.setup_code_hash is 'SHA-256 hash of the one-time setup code for the first local admin.';
comment on column tenants.setup_expires_at is 'When the setup code expires.';
comment on column tenants.setup_used_at is 'When the setup code was consumed. Null means unused.';

grant select, update (setup_code_hash, setup_expires_at, setup_used_at) on tenants to dlp_app, dlp_system;
