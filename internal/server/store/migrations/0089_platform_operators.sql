-- The platform operator: the superadmin who runs the deployment, signs in with
-- an emailed code, and drives the platform plane (/api/v1/platform/*) from a
-- console instead of a shared token.
--
-- Who is an operator is not data here. It is a server setting
-- (-platform-operators / DLP_PLATFORM_OPERATORS, a list of emails), so no
-- tenant owner or admin can grant it, and removing an address from the setting
-- ends that person's access on the next request whatever sessions they hold.
-- These tables hold only the sign-in mechanics.
--
-- Both are deployment-wide: no tenant_id, no RLS, written and read through the
-- system role only, like platform_audit (0073) and feature_kill_switches
-- (0074). dlp_app has no grant on either, so a tenant's request path cannot
-- read an operator code or session even by mistake.

create table operator_login_codes (
    email       text        primary key,
    code_hash   bytea       not null,
    expires_at  timestamptz not null,
    consumed_at timestamptz,
    attempts    integer     not null default 0,
    created_at  timestamptz not null default now()
);

create table operator_sessions (
    id           uuid        primary key,
    token_hash   bytea       not null unique,
    email        text        not null,
    created_at   timestamptz not null default now(),
    last_seen_at timestamptz not null default now(),
    expires_at   timestamptz not null,
    revoked_at   timestamptz,
    user_agent   text,
    ip           text
);
create index operator_sessions_email_idx on operator_sessions (email);

grant select, insert, update, delete on operator_login_codes, operator_sessions to dlp_system;

-- Negotiated prices for one tenant, set by the platform operator: a per-device
-- plan price and per-feature metered prices that replace the list price for this
-- tenant alone. One column on tenants rather than a table, like data_residency
-- (0088): a tenant has at most one set, the record of changing it lives on the
-- platform_audit chain, and the column rides tenants' own forced row-level
-- security, so a tenant reads its own prices and only the system role writes
-- them. '{}' means "list prices".
alter table tenants add column if not exists custom_prices jsonb not null default '{}';
