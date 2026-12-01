-- Migration 0346: backup_manifests table.
--
-- Each row records one encrypted, signed backup created by the operator's
-- `-backup` subcommand.  Backups are per-tenant (tenant_id), stored under
-- /var/backups/dssone/ (configurable via the backup-dir flag), encrypted with
-- the deployment KEK, and signed with the patch bundle-signing key.

create table if not exists backup_manifests (
    id            uuid      not null default gen_random_uuid() primary key,
    tenant_id     uuid      not null references tenants(id) on delete cascade,
    backup_id     text      not null,
    created_at    timestamptz not null default now(),
    created_by    uuid      not null references users(id),
    size_bytes    bigint    not null default 0,
    key_fingerprint text   not null,
    signature     text      not null,
    retained_until timestamptz not null,
    status        text      not null default 'complete',
    checksum      text      not null
);

create index if not exists backup_manifests_tenant_idx
    on backup_manifests (tenant_id, created_at desc);
