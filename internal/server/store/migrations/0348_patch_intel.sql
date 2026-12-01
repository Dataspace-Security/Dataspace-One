-- Migration 0348: patch intelligence snapshots (package update intelligence).
--
-- An intel snapshot is the parsed update-intelligence document (Windows releases,
-- winget apps, resolved installers) the acquisition zone builds and transfers to
-- the isolated server. The server stores it so the Library and acquisition
-- requests can answer "what is the newest version?" without fetching the intel
-- file again.

create table patch_intel_snapshots (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    source          text not null default '',
    version         int not null default 1,
    generated_at    text not null default '',
    apps_source     text not null default '',
    windows         jsonb not null default '[]',
    apps            jsonb not null default '[]',
    resolved        jsonb not null default '[]',
    warnings        jsonb not null default '[]',
    imported_at     timestamptz not null default now(),
    imported_by     text not null default '',

    unique (tenant_id, id)
);

alter table patch_intel_snapshots enable row level security;
alter table patch_intel_snapshots force row level security;

create policy tenant_isolation on patch_intel_snapshots
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_intel_snapshots to dlp_app, dlp_system;

create index patch_intel_snapshots_tenant_imported_idx
    on patch_intel_snapshots (tenant_id, imported_at desc);

-- Per-entry index for KB lookups (the compliance page queries "is this KB in intel?").
create index patch_intel_snapshots_windows_kb_idx
    on patch_intel_snapshots using gin (windows jsonb_path_ops);
