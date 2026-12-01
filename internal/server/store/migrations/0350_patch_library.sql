-- Migration 0350: patch library (winget package catalogue cache).
--
-- The Library caches the installer and description details of winget packages
-- the intel document resolved. It is community-supplied metadata (descriptions,
-- licenses, URLs) and is never trusted for deployment: the signed bundle is what
-- gets installed. The cache lets the console show "what could be imported?" and
-- the import button compute whether the package qualifies.

create table patch_library (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    winget_id       text not null default '',
    version         text not null default '',
    publisher       text not null default '',
    description     text not null default '',
    license         text not null default '',
    homepage        text not null default '',
    publisher_url   text not null default '',
    installers      jsonb not null default '[]',
    resolved_at     text not null default '',
    importable      text not null default 'unknown',
    import_reason   text not null default '',
    updated_at      timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, winget_id, version)
);

alter table patch_library enable row level security;
alter table patch_library force row level security;

create policy tenant_isolation on patch_library
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_library to dlp_app, dlp_system;

create index patch_library_tenant_winget_idx
    on patch_library (tenant_id, winget_id);

create index patch_library_tenant_importable_idx
    on patch_library (tenant_id, importable);

-- Tags attached to library entries (e.g. "browser", "driver", "approved").

create table patch_library_tags (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    package_id  text not null,
    tag         text not null,
    tagged_by   text not null default '',
    tagged_at   timestamptz not null default now(),

    primary key (tenant_id, package_id, tag)
);

alter table patch_library_tags enable row level security;
alter table patch_library_tags force row level security;

create policy tenant_isolation on patch_library_tags
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_library_tags to dlp_app, dlp_system;
