-- The platform audit trail: a hash-chained, append-only record of every
-- superadmin act.
--
-- # Why not the per-tenant audit chain
--
-- A superadmin act is a platform act, not a tenant's own. Some acts name no
-- tenant at all (editing the price catalogue, flipping a global kill switch);
-- others name one (granting an entitlement, suspending a workspace). Writing
-- either into a single tenant's hash chain (audit_log, keyed by tenant_id) is
-- wrong twice over: the catalogue edit has no tenant to belong to, and the
-- entitlement grant would attribute a platform decision to a tenant principal
-- and splice an event into evidence the tenant's own operators are shown. That
-- muddies separation of duty -- the whole point of a superadmin plane that is
-- not a console role.
--
-- So the platform log is its own deployment-wide table with its own single
-- global hash chain, tamper-evident the same way audit_log is: each row
-- carries prev_hash/row_hash over the length-prefixed hashing discipline in
-- audit.go. The affected tenant, when there is one, is recorded as a column
-- (target_tenant), never as the chain key.
--
-- # Not tenant-scoped
--
-- Like deployment_key (0020), patch_signing_key (0068) and feature_prices
-- (0069), this table is a property of the deployment, not of a tenant: it has
-- no tenant_id and no row-level security, and it is deliberately absent from
-- tenantScopedTables in isolation_test.go.
--
-- # Append-only
--
-- Grants mirror audit_log: the system role (the superadmin console) may insert
-- and read; the app role may only read. No update, no delete to either role,
-- so the chain cannot be rewritten after the fact.
create table platform_audit (
    id            uuid        primary key,
    seq           bigint      not null,
    occurred_at   timestamptz not null default now(),
    -- The principal is the platform itself: a superadmin act is reached by the
    -- shared platform token, not by a user row, so there is no email to record.
    actor         text        not null default 'platform',
    action        text        not null,
    target_type   text,
    target_id     text,
    -- The affected tenant when the act names one; null for a deployment-wide
    -- act like a catalogue edit or a global kill switch.
    target_tenant uuid,
    detail        jsonb       not null default '{}',
    prev_hash     bytea       not null,
    row_hash      bytea       not null,

    unique (seq)
);

-- Append-only, like audit_log: the superadmin writes through the system role,
-- every reader only reads. No update or delete to either role.
grant select, insert on platform_audit to dlp_system;
grant select on platform_audit to dlp_app;
