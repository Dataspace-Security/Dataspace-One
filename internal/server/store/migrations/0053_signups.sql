-- Self-serve workspace sign-up: a person with a work email creates a tenant
-- for their organisation without an operator provisioning it -- see
-- internal/server/api/signup.go. The multi-tenant service exposes this
-- behind the -signup flag; the private edition never does, since its one
-- tenant is provisioned at install time.
--
-- What a workspace is sold as. Shared with the billing migration, which adds
-- the same columns with the same specifications, so the two apply cleanly in
-- either order. region is where the tenant's events, evidence hashes and
-- audit rows live -- picked once at sign-up, never changed without a
-- migration, which is why it is a column on the tenant and not a setting.
-- The trial is 14 days on a seat_limit of 25 devices: a tenant that enrols
-- the 26th is the one asked for a card, not the one that signed up.
alter table tenants add column if not exists region text not null default 'ap-south-1';
alter table tenants add column if not exists plan text not null default 'trial';
alter table tenants add column if not exists trial_ends_at timestamptz;
alter table tenants add column if not exists seat_limit integer not null default 25;
alter table tenants add column if not exists billing_cycle text not null default 'monthly';

-- A sign-up in flight: everything the form collected, held until the person
-- proves they can read the mailbox they named, by typing back a 6-digit
-- code. Nothing here is a tenant yet -- the tenant, its owner and the first
-- session are all created in one transaction when the code verifies
-- (store.CompleteSignup), so a sign-up that is abandoned leaves no half-made
-- workspace behind and no slug held hostage by it.
--
-- Not tenant-scoped, and cannot be: the whole point of a row here is that its
-- tenant does not exist yet -- the same reason login_rate_limits and
-- `deployment` have no tenant_id and no row-level security. Reached only
-- through the system role, from the three unauthenticated sign-up endpoints.
--
-- The code is stored hashed, the same reasoning login_otps gives: this table
-- is a target, and its worth to an attacker who reads it should be nothing.
-- One row per attempt, not per address: a person who starts over gets a
-- fresh row with a fresh code, and the old one simply expires.
create table signups (
    id           uuid primary key,

    email        text not null,
    name         text not null,
    org_name     text not null,
    slug         text not null,
    region       text not null,
    plan         text not null,
    billing_cycle text not null default 'monthly',

    code_hash    bytea not null,
    -- 15 minutes: longer than a sign-in code, because the person has just
    -- filled in a four-step form and is switching to their inbox for the
    -- first time, not re-reading a mailbox they already have open.
    expires_at   timestamptz not null,
    -- consumed_at is set when the code verifies and the workspace is made,
    -- and also on the attempt that exhausts the guess cap -- either way this
    -- row is spent and the person starts again. Distinct from deleting it: a
    -- second verification with the same code, correct or not, must never
    -- create a second workspace.
    consumed_at  timestamptz,
    attempts     integer not null default 0,

    created_at   timestamptz not null default now()
);

-- Verification is a lookup by id; nothing scans this table. The expiry index
-- is for a later sweep of abandoned rows, the same position login_rate_limits
-- took: cardinality is bounded by sign-ups started, which is small.
create index signups_expiry_idx on signups (expires_at);

-- Every write lands before a tenant exists, so only the system role touches
-- this table; the request-path role has no business here at all.
grant select, insert, update, delete on signups to dlp_system;
