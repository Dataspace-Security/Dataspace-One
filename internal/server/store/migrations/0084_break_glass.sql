-- Time-boxed, reason-required, auto-expiring elevation ("break-glass", FEAT-004).
-- UNVERIFIED: written on a host with no Go toolchain or Postgres; CI applies it.
--
-- NOT the SSO recovery session (tenancy.Principal.BreakGlass,
-- store.CreateBreakGlassSession). That is a sign-in path; this is a grant of
-- extra permission to an already signed-in user for at most two hours.
--
-- Rules that live in the schema:
--   * a reason of at least 15 characters;
--   * the window is at most 2 hours (bg_window), so a grant can never be
--     long-lived even if Go is wrong;
--   * expiry is evaluated in SQL on every read (expires_at > now), never by a
--     sweeper, so a stopped worker cannot leave a grant alive.
--
-- Rules that live in Go, deliberately not in a partial unique index: "one live
-- grant per user" is checked inside the activating transaction with the user
-- row locked. A partial index on expires_at cannot reference now(), and a
-- plain unique index would let an expired-but-unrevoked row block a new
-- request.
--
-- ended_audited is set by whichever path writes the audit row for the end of
-- the grant (revoke, or the expiry sweep), so the sweep is idempotent and safe
-- on every replica.
--
-- Tenant-scoped with FORCED per-tenant RLS, like every tenant table.

create table break_glass_grants (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    id            uuid not null,
    user_id       uuid not null,
    reason        text not null check (length(btrim(reason)) >= 15),
    requested_at  timestamptz not null default now(),
    expires_at    timestamptz not null,
    revoked_at    timestamptz,
    revoked_by    uuid,
    end_reason    text,
    ended_audited boolean not null default false,
    client_ip     text not null default '',

    primary key (tenant_id, id),
    constraint bg_window check (expires_at > requested_at and expires_at <= requested_at + interval '2 hours'),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade
);

create index break_glass_grants_user_idx on break_glass_grants (tenant_id, user_id, expires_at);
create index break_glass_grants_unaudited_idx on break_glass_grants (expires_at) where not ended_audited;

alter table break_glass_grants enable row level security;
alter table break_glass_grants force row level security;

create policy tenant_isolation on break_glass_grants
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on break_glass_grants to dlp_app, dlp_system;

-- The two alert kinds the owner notification uses (internal/server/notify
-- Kind). The preference check lists the same vocabulary as the Go catalogue.
alter table notification_preferences drop constraint notification_preferences_kind_check;
alter table notification_preferences add constraint notification_preferences_kind_check check (kind in (
    'incident.assigned', 'incident.critical', 'incident.high',
    'approval.requested', 'incident.overdue', 'rollout.halted',
    'enforcement.disabled', 'weekly.summary',
    'breakglass.activated', 'breakglass.ended'));
