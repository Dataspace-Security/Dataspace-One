-- Email one-time codes: a third way to sign in, alongside SSO and the
-- development token, for a user who already has an account -- see
-- internal/server/api/otp.go. This never creates an account; it only proves
-- someone can read a specific user's mailbox.
--
-- One row per user with an outstanding code, not one per request: requesting
-- a new code invalidates whatever was issued before, the same way a password
-- reset link invalidates the last one. Only the hash is stored -- never the
-- code itself -- for the same reason a password is never stored in the
-- clear: this table is a target, and its worth to an attacker who reads it
-- should be nothing.
create table login_otps (
    tenant_id    uuid not null references tenants (id) on delete cascade,
    user_id      uuid not null,

    code_hash    bytea not null,
    expires_at   timestamptz not null,
    -- consumed_at is set on a successful verification, and also on the
    -- attempt that exhausts otp_max_attempts -- either way, this code is
    -- spent and a fresh one must be requested. Distinct from simply deleting
    -- the row: a second verification attempt with the same code, correct or
    -- not, must never succeed twice.
    consumed_at  timestamptz,
    attempts     int not null default 0,

    created_at   timestamptz not null default now(),

    primary key (tenant_id, user_id),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade
);

alter table login_otps enable row level security;
alter table login_otps force row level security;

create policy tenant_isolation on login_otps
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on login_otps to dlp_app, dlp_system;
