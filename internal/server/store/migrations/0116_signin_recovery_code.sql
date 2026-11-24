-- The owner recovery (break-glass) code becomes a workspace sign-in setting.
--
-- It lived on tenant_oidc (0056), so a workspace that signs in with SAML
-- only had no code at all: with an IP allow-list saved, the platform
-- operator's clear was its only way back in. The code is now the
-- workspace's, minted by saving either SSO configuration or by an owner
-- under Sign-in settings, and redeemable whichever SSO the workspace uses.
--
-- Only the hash, as before. Like tenant_oidc it is read and written only
-- through the system role: the request path never needs it, and a dump of
-- what dlp_app can read must not include it.

create table tenant_signin_recovery (
    tenant_id  uuid primary key references tenants (id) on delete cascade,
    code_hash  bytea not null,
    created_at timestamptz not null default now(),
    -- Who minted it, for the settings page; null when the save was not a
    -- person's (or the code was carried over from tenant_oidc below).
    created_by uuid
);

-- Existing codes keep working: copy each unspent OIDC code across, before
-- this table's own row security is switched on. tenant_oidc is under FORCE
-- ROW LEVEL SECURITY and migrations bind no tenant, so a plain select from it
-- here would see nothing (0021_triage_backfill_redo.sql explains); its row
-- security is off only inside this transaction.
--
-- The old column stays for now: the store still reads it as a fallback and
-- spends it with the new row, so a replica on the previous release
-- mid-upgrade does not strand a code it has just minted.
alter table tenant_oidc disable row level security;

insert into tenant_signin_recovery (tenant_id, code_hash, created_at)
select tenant_id, recovery_code_hash, updated_at
from tenant_oidc
where recovery_code_hash is not null
on conflict (tenant_id) do nothing;

alter table tenant_oidc enable row level security;

alter table tenant_signin_recovery enable row level security;
alter table tenant_signin_recovery force row level security;

create policy tenant_isolation on tenant_signin_recovery
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on tenant_signin_recovery to dlp_system;
