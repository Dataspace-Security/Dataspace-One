-- Patch intake and quarantine.
--
-- The offline patcher receives signed .pmb bundles into a drop directory,
-- validates each one (signature, replay sequence, duplicate bundle_id,
-- catalog conflicts) and records what it learned here before any package is
-- ever offered for approval. A rejected bundle is kept with its failing
-- checks so an operator can see why; a validated bundle keeps the original
-- signed manifest bytes (and signature) so an endpoint can verify the chain
-- end to end.
--
-- Ported from the SQLite `bundles` and `source_sequences` tables in
-- internal/patch/store/db.go. The integer autoincrement id becomes a uuid,
-- and every table is tenant-scoped with FORCED per-tenant RLS the way the
-- rest of the control plane is (see 0001_core.sql and 0062_custom_detectors.sql).

create table patch_bundles (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    bundle_id     text not null default '',
    source        text not null default '',
    sequence      bigint not null default 0,
    key_id        text not null default '',
    state         text not null,
    filename      text not null,
    file_sha256   text not null,
    file_size     bigint not null,
    received_at   timestamptz not null default now(),
    package_count int not null default 0,
    checks        jsonb not null default '[]',
    error         text not null default '',
    -- The original signed manifest bytes and its detached signature, kept so
    -- an endpoint can verify the content it is about to install against what
    -- the vendor signed (SignedManifest in catalog.go).
    manifest      bytea,
    signature     text not null default '',

    -- A child table references a bundle by its business key (tenant_id,
    -- bundle_id); the composite unique makes that reference cross-tenant safe
    -- the way (tenant_id, id) does for the uuid-keyed tables in 0001_core.sql.
    unique (tenant_id, id),
    unique (tenant_id, bundle_id)
);
-- Only one bundle_id may be in the validated state at a time; earlier
-- rejected deliveries of the same id stay for history. (Ported from the
-- SQLite partial unique index bundles_validated_id.)
create unique index patch_bundles_validated_id
    on patch_bundles (tenant_id, bundle_id) where state = 'validated';
create index patch_bundles_file_sha on patch_bundles (tenant_id, file_sha256);

alter table patch_bundles enable row level security;
alter table patch_bundles force row level security;

create policy tenant_isolation on patch_bundles
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_bundles to dlp_app, dlp_system;

create table patch_source_sequences (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    source        text not null,
    last_sequence bigint not null,

    primary key (tenant_id, source)
);

alter table patch_source_sequences enable row level security;
alter table patch_source_sequences force row level security;

create policy tenant_isolation on patch_source_sequences
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_source_sequences to dlp_app, dlp_system;
