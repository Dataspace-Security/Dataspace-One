-- Members and roles: invitations, and the two facts about a human account
-- that the Settings page's read-only "Users" card could not act on because
-- nothing stored them -- see docs/features/10-identity-access-administration.md.
--
-- Until this, a console account came into being one of two ways: just-in-time
-- from SSO (tenant_oidc.provision_users) or by hand against the database. A
-- tenant without an identity provider -- the email-code deployment
-- 0033_login_otps.sql exists for -- had no way at all to add a second
-- administrator from the console. An invitation is that way: a row naming an
-- address and the role it will hold, which the OTP sign-in path honours as if
-- the user already existed, creating the account on the first verified code.

-- A removed member keeps their users row. The audit log joins actor_id to
-- users for the actor's email, incidents keep assigned_by and resolved_by, and
-- a deleted row would turn every one of those into a dangling id. Removal is
-- therefore disabled = true plus this timestamp: the account can never sign in
-- again (FindUser and LookupSession already refuse a disabled user), it drops
-- out of the member list, and everything that ever pointed at it still
-- resolves. Distinct from a suspension, which is disabled = true alone and
-- meant to be reversed.
alter table users add column if not exists removed_at timestamptz;

create table invitations (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    email        text not null,
    role         text not null
        constraint invitations_role_check check (role in ('owner', 'admin', 'analyst', 'auditor')),
    invited_by   uuid not null,
    created_at   timestamptz not null default now(),
    -- Seven days from creation (InvitationLifetime); resending extends it.
    -- Never null for the same reason enrollment_tokens.expires_at is not: an
    -- open invitation with no expiry is a standing way into the console for
    -- whoever ends up reading that mailbox.
    expires_at   timestamptz not null,
    accepted_at  timestamptz,
    revoked_at   timestamptz,

    -- The one-time code for an invitee lives on the invitation rather than in
    -- login_otps, whose primary key is (tenant_id, user_id) with a foreign key
    -- to users -- there is no user yet, which is the whole point. The four
    -- columns mirror login_otps exactly and are consumed the same way (see
    -- VerifyInvitationOTP): hash only, never the code; consumed on success and
    -- on the attempt that exhausts MaxOTPAttempts; a fresh request replaces
    -- the last.
    code_hash        bytea,
    code_expires_at  timestamptz,
    code_consumed_at timestamptz,
    code_attempts    int not null default 0,

    unique (tenant_id, id),
    foreign key (tenant_id, invited_by) references users (tenant_id, id)
);
create index invitations_tenant_idx on invitations (tenant_id);
-- One open invitation per address, case-insensitively. A second invite for
-- the same person is an update of the first (new role, new expiry, new
-- inviter) rather than a second row that would race it to acceptance; the
-- partial index is what the insert's ON CONFLICT infers against. Accepted and
-- revoked rows fall out of the index, so an address can be invited again
-- after either.
create unique index invitations_open_email_idx
    on invitations (tenant_id, lower(email))
    where accepted_at is null and revoked_at is null;

alter table invitations enable row level security;
alter table invitations force row level security;

create policy tenant_isolation on invitations
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on invitations to dlp_app, dlp_system;
