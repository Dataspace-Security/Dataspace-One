-- G-101: TOTP mandatory by default for private installs
-- Adds mfa_required column to users. Default is "all" (matching tenant default),
-- but on private installs the tenant_identity_settings default is also "all".
-- SaaS tenants have "off" at the tenant level, inherited by users.

alter table users add column if not exists mfa_required text not null default 'all';

comment on column users.mfa_required is
    'Per-user MFA override: off, admins (inherited from tenant), or all.';

-- Allow the app to read the column; RLS scopes it to the tenant.
grant select, update (mfa_required) on users to dlp_app;
