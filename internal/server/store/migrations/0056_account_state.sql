-- Account lifecycle: trial, payment failure, suspension, and the SSO
-- break-glass path. The facts the pure state function in
-- internal/server/tenancy/account.go reads, and nothing it could derive.
--
-- The shape this encodes is the one design/console/boards/SaasStates.dc.html
-- draws: when the *account* rather than the fleet is the problem, agents keep
-- enforcing the last published bundle throughout and only the console
-- degrades -- first to a banner, then to read-only, then to owners-only. None
-- of these columns is read on the agent path (internal/server/agentapi), by
-- design; protection never stops because a card was declined.

-- plan and trial_ends_at are shared with the sign-up and billing work, which
-- add the same columns with the same specs. `if not exists` on both sides
-- lets either migration land first.
alter table tenants add column if not exists plan text not null default 'trial';
alter table tenants add column if not exists trial_ends_at timestamptz;

-- Suspension is a platform act, never a tenant's own: there is no console
-- endpoint that sets it, only the platform-token operations in
-- internal/server/api/account.go and the dunning tick's day-30 step. The
-- reason is one of three and is shown to owners on the gate; a free-text
-- reason would end up carrying a support thread nobody meant to publish.
alter table tenants add column if not exists suspended_at timestamptz;
alter table tenants add column if not exists suspended_reason text
    constraint tenants_suspended_reason_check
        check (suspended_reason is null
               or suspended_reason in ('non_payment', 'terms', 'legal_hold'));

-- Dunning. payment_failed_at is the clock every step is measured from --
-- day 0 warn, day 3 warn, day 7 critical, day 14 read-only, day 30
-- suspended -- and dunning_step is the furthest step the maintenance tick
-- has recorded reaching, so a step is crossed once and an email for it can
-- be sent once. Clearing payment_failed_at (a successful charge) resets the
-- whole sequence; nothing else does.
alter table tenants add column if not exists payment_failed_at timestamptz;
alter table tenants add column if not exists dunning_step smallint not null default 0;

-- When the console went read-only, whichever of the two paths (trial ended,
-- dunning day 14) got it there. Informational: the state function decides
-- read-only from the clocks above, this records when it was first observed so
-- the gate can say "since 15 Oct" rather than recomputing it.
alter table tenants add column if not exists read_only_since timestamptz;

-- The break-glass fallback: while set and in the future, the sign-in page
-- leads with email codes for everyone in the tenant, because SSO is known to
-- be broken. Only a break-glass session can set it, and saving a new OIDC
-- configuration clears it -- the fix is what ends the fallback.
alter table tenants add column if not exists otp_fallback_until timestamptz;

-- The recovery code minted when SSO is configured and shown exactly once.
-- Only the hash, for the same reason login_otps stores only a hash: this is
-- the one credential that bypasses the identity provider, and a dump of this
-- table must not be a way in.
alter table tenant_oidc add column if not exists recovery_code_hash bytea;

-- A session issued through the recovery code rather than the IdP. Marked so
-- the audit log can say so, the session list can show it, and the one
-- endpoint that lets such a session act (POST /api/v1/auth/oidc/fallback)
-- can require it. Sixty minutes rather than SessionLifetime, set by the
-- store when it issues one.
alter table sessions add column if not exists break_glass boolean not null default false;
