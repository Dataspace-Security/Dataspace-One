-- Which key encryption key sealed this database.
--
-- # The failure this prevents
--
-- One KEK protects every secret the platform holds at rest: tenant CA private
-- keys, bundle signing keys, EDM dataset salts, SIEM webhook secrets, OIDC
-- client secrets. It arrives as an environment variable, and until this table
-- existed nothing compared it against the key the stored ciphertext was actually
-- sealed under.
--
-- Started with the wrong one, the control plane came up reporting healthy. It
-- issued enrollment tokens quite happily -- so an operator handed them to a
-- fleet -- and failed to publish a bundle with an opaque "internal error",
-- because pki.Open is deliberately opaque so that an attacker with database
-- access cannot tell whether they have guessed the key. Nothing anywhere said
-- "the key is wrong".
--
-- The worse case is quieter. New sealing keeps working: a tenant provisioned
-- after the swap gets a CA sealed under the new key. Now half the database opens
-- under one key and half under the other, no row records which, and there is no
-- single key that recovers the deployment. That is permanent, silent data loss
-- caused by a typo in a deployment variable.
--
-- # Why a sealed canary rather than a hash of the key
--
-- The check is "can this sealer open what sealed the data", not "is this the
-- same byte string". A hash would only work for a locally held key; the SaaS
-- edition's sealer is KMS-backed and never sees key material, so there is
-- nothing to hash. Opening a canary works for both, and it also catches the
-- cases a hash would miss -- a key that is right but a cipher or KMS key version
-- that is not.
--
-- The fingerprint beside it is diagnostic only, and is not what the check reads.
-- Eight bytes of a domain-separated SHA-256 over a 256-bit random key is not
-- brute-forceable, and being able to say "this database was sealed under a3f2...
-- and this process holds 91bc..." turns an outage into a two-minute fix.
--
-- # Not tenant-scoped
--
-- The KEK is a property of the deployment, not of a tenant, so this table has no
-- tenant_id and no row-level security. It holds no plaintext secret: a canary
-- ciphertext and a truncated fingerprint.
create table deployment_key (
    -- Exactly one row, enforced rather than assumed. A second row would mean two
    -- answers to "which key sealed this database", which is the question the
    -- table exists to make unambiguous.
    id smallint primary key default 1 constraint deployment_key_singleton check (id = 1),

    -- A known plaintext sealed under the KEK. Opening it is the check.
    canary bytea not null,

    -- Truncated, domain-separated digest of the key, for the error message.
    -- Null when the sealer holds no key material of its own (a KMS).
    fingerprint bytea,

    established_at timestamptz not null default now(),
    -- Set when an operator has deliberately accepted a key change, losing access
    -- to everything sealed under the previous one. Kept so that "why can nothing
    -- decrypt" has an answer six months later.
    replaced_at timestamptz
);

-- The check runs at startup, before any tenant is bound, so it goes through the
-- system role. No delete: removing the row is a way to make a wrong key look
-- like a first start, which is precisely the mistake this prevents.
grant select, insert, update on deployment_key to dlp_system;
grant select on deployment_key to dlp_app;
