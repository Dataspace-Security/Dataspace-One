-- Patch signing key rotation documents (Stage 5 FEAT-006).
-- UNVERIFIED: written on a host with no Go toolchain or Postgres; CI applies it.
--
-- DEPLOYMENT-WIDE, like patch_signing_key (0068) and platform_audit (0073): the
-- patch signing key belongs to the deployment, not to a tenant, so a rotation
-- document does too. There is no tenant_id and no row-level security, and this
-- table is deliberately NOT in internal/server/store/isolation_test.go (that
-- list is tenant tables only).
--
-- Each row is one signed document that tells devices to pin a new patch
-- signing key. Devices apply them strictly in seq order, so seq is a gapless
-- sequence starting at 1 (the writer takes an advisory lock and uses max+1; the
-- primary key makes a duplicate impossible). doc and signature are stored
-- exactly as signed and served byte for byte. Public material only: nothing
-- here is secret.
--
-- Append-only: the system role may select and insert, nothing may update or
-- delete, so history cannot be rewritten after a device has applied it.
create table patch_key_rotations (
    seq           bigint primary key check (seq > 0),
    doc           bytea not null,
    signature     bytea not null,
    signer_key_id text not null,
    created_at    timestamptz not null default now(),
    created_by    text not null default ''
);

grant select, insert on patch_key_rotations to dlp_system;
grant select on patch_key_rotations to dlp_app;
