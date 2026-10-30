-- The deployment-wide bundle-signing key.
--
-- # What this key is, and is not
--
-- The offline patcher signs every bundle manifest with one ed25519 key so an
-- air-gapped endpoint can verify, with only the public half, that the content
-- it is about to install came from this deployment and was not tampered with
-- in transit through the drop directory. It is the counterpart of the SQLite
-- patcher's signing key, now sealed at rest like every other secret.
--
-- It is NOT the per-tenant CA that signs agent mTLS certificates (tenant_cas):
-- that is tenant-scoped and identifies an agent to the control plane. This key
-- is a property of the deployment as a whole -- one signer for the bundle
-- stream the whole fleet trusts -- so, like deployment_key (0020), it has no
-- tenant_id and no row-level security.
--
-- # Sealed, like tenant_signing_keys
--
-- The private half is an ed25519 key sealed under the KEK via pki.Sealer
-- (SigningKey.Seal / LoadSigningKey), exactly as tenant_signing_keys are, so it
-- never sits in plaintext at rest. The public half is stored alongside it so
-- verification needs no unseal. A new sealed column must also be registered in
-- internal/server/store/sealed.go so a key rotation of the KEK re-seals it; a
-- forgotten column is a silent omission (that file carries the warning).
--
-- # Singleton active, history retained
--
-- Exactly one row is active (retired_at is null) and signs new bundles; rotating
-- the key retires the current row (sets retired_at) and inserts a new active
-- one. Old rows are kept so a bundle signed under a previous key still has its
-- public half on record for verification and audit.
create table patch_signing_key (
    id         uuid primary key,
    -- ed25519 public key (verification half; no secret).
    public     bytea not null,
    -- ed25519 private key, sealed under the KEK (pki.Sealer). Never plaintext.
    private    bytea not null,
    created_at timestamptz not null default now(),
    -- Null while active; set when the key is rotated out. Old rows stay so a
    -- bundle signed under a retired key can still be verified later.
    retired_at timestamptz
);

-- At most one active signing key at a time. A partial unique index over a
-- constant means any two rows with retired_at is null collide, so only one row
-- can ever be active; retired rows (retired_at set) are not indexed and are
-- kept without limit.
create unique index patch_signing_key_active
    on patch_signing_key ((true)) where retired_at is null;

-- Deployment-wide, like deployment_key (0020): the system role manages it; the
-- app role may read the public half to verify. No delete -- a retired key is
-- kept, not removed.
grant select, insert, update on patch_signing_key to dlp_system;
grant select on patch_signing_key to dlp_app;
