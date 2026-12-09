-- Patch: the operating systems' own update channels (PRD 7.5, 7.6, 7.12).
--
-- 1. native_sources: which OS update sources a device's agent installs
--    native-source packages from (apt, dnf, yum, zypper, snap, flatpak,
--    windows_update, fwupd), as it reports on each patch sync. A native
--    package is not applicable on a device whose agent cannot install it.
--    Older agents report none.
alter table patch_endpoints
    add column native_sources jsonb not null default '[]';

-- 2. The tenant's Windows channel settings: Windows Update for Business
--    deferrals per fleet ring (sent to devices in the signed ops document)
--    and whether OS patches are left to ConfigMgr on devices with its client.
create table patch_windows_channels (
    tenant_id          uuid primary key references tenants (id) on delete cascade,
    wufb_enabled       boolean not null default false,
    -- [{quality_days, feature_days}] for fleet rings 0 (pilot) .. 4 (general).
    wufb_rings         jsonb not null default '[]',
    configmgr_defer_os boolean not null default false,
    updated_by         text not null default '',
    updated_at         timestamptz not null default now()
);

alter table patch_windows_channels enable row level security;
alter table patch_windows_channels force row level security;

create policy tenant_isolation on patch_windows_channels
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_windows_channels to dlp_app, dlp_system;
