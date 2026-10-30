-- Patch catalog: the packages a validated bundle delivered.
--
-- One row per package in its lifecycle (quarantined -> approved | rejected |
-- revoked | purged). Packages are never auto-approved; publication to the
-- immutable repository happens only once the approval policy is satisfied
-- (SetPackageState in internal/patch/store/catalog.go).
--
-- Ported from the SQLite `packages` table: the base columns in db.go plus the
-- additive columns in internal/patch/store/migrate.go (superseded_by,
-- package_name, prerequisites, expected_ubr, exe, formats). The text PRIMARY
-- KEY package_id becomes a tenant-scoped business key behind a uuid id, and
-- bundle_id is a composite FK to patch_bundles so a package can never point at
-- another tenant's bundle.

create table patch_packages (
    id               uuid primary key,
    tenant_id        uuid not null references tenants (id) on delete cascade,
    package_id       text not null,
    bundle_id        text not null,
    title            text not null,
    vendor           text not null,
    kind             text not null,
    version          text not null,
    kb               text not null,
    product_code     text not null,
    severity         text not null,
    release_date     text not null,
    supersedes       jsonb not null default '[]',
    applicability    jsonb not null default '{}',
    file_name        text not null,
    size             bigint not null,
    sha256           text not null,
    source_url       text not null,
    vendor_signature jsonb not null default '{}',
    quarantine_path  text not null,
    state            text not null,
    state_reason     text not null default '',
    state_by         text not null default '',
    state_at         text not null,
    created_at       text not null,
    superseded_by    text not null default '',
    package_name     text not null default '',
    prerequisites    jsonb not null default '[]',
    expected_ubr     int not null default 0,
    exe              text not null default '',
    formats          text not null default '',

    unique (tenant_id, id),
    unique (tenant_id, package_id),
    foreign key (tenant_id, bundle_id)
        references patch_bundles (tenant_id, bundle_id) on delete cascade
);
create index patch_packages_tenant_state_idx on patch_packages (tenant_id, state);

alter table patch_packages enable row level security;
alter table patch_packages force row level security;

create policy tenant_isolation on patch_packages
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_packages to dlp_app, dlp_system;
