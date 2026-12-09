-- PRD 16: a proper sign-in history. Until now the only record was the
-- auth.signin / auth.local_login audit rows, which say who got in but not who
-- failed, from where, with what, or whether a second factor followed.
--
-- One row per attempt that reached a decision: success, failure (wrong
-- password, unknown person), locked (the lockout refused it before the
-- password was looked at) or refused (an allow-list, a suspended workspace).
-- A success carries the session it minted; the session's later second
-- factor is stamped onto the same row (mfa_method, mfa_at), so the view can
-- say "MFA used" without joining sessions, which are pruned.
--
-- Append-only for the request role except that one stamp: select, insert,
-- and update of the two MFA columns. user_id is null for a failure that
-- named nobody we know; the address is kept as typed (lowered, at most 320
-- characters) so a brute force against one account is visible.

create table signin_events (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    id          uuid not null,
    user_id     uuid,
    email       text not null default '' check (char_length(email) <= 320),
    method      text not null check (char_length(method) between 1 and 32),
    result      text not null check (result in ('success', 'failure', 'locked', 'refused')),
    reason      text not null default '' check (char_length(reason) <= 200),
    ip          text not null default '' check (char_length(ip) <= 64),
    user_agent  text not null default '' check (char_length(user_agent) <= 512),
    session_id  uuid,
    mfa_method  text check (mfa_method in ('totp', 'passkey', 'idp')),
    mfa_at      timestamptz,
    occurred_at timestamptz not null default now(),
    primary key (tenant_id, id),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete set null (user_id)
);

create index signin_events_recent_idx on signin_events (tenant_id, occurred_at desc);
create index signin_events_user_idx on signin_events (tenant_id, user_id, occurred_at desc);
create index signin_events_session_idx on signin_events (tenant_id, session_id) where session_id is not null;

alter table signin_events enable row level security;
alter table signin_events force row level security;
create policy tenant_isolation on signin_events
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert on signin_events to dlp_app, dlp_system;
grant update (mfa_method, mfa_at) on signin_events to dlp_app, dlp_system;
grant delete on signin_events to dlp_system;
