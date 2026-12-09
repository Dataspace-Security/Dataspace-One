-- Active network discovery and the DHCP and SCCM importers (PRD 33).
--
-- The passive observer (0418) reports only what a device's operating system
-- already knows. An active scan sends packets -- an echo request and a TCP
-- connect to a few management ports per address -- so it needs two separate
-- yeses: the workspace capability 'network_scan' (the owner, with a second
-- factor, under Security controls) and an administrator designating the
-- device as a scanner (devices.network_scanner). The device learns both only
-- from its signed ops document; the agent itself refuses to leave its own
-- private subnets or to scan more than a /22 a run.
alter table devices add column network_scanner boolean not null default false;

alter table tenant_capabilities drop constraint tenant_capabilities_capability_check;
alter table tenant_capabilities add constraint tenant_capabilities_capability_check check (capability in (
    'device_isolation', 'file_retrieval', 'remote_connect', 'script.run', 'fim', 'app_control',
    'network_scan'));

-- One row per run a scanner reported, for the console's "last scan" line.
-- The machines themselves go into discovered_assets with source
-- 'network_scan'; this keeps only what was scanned and how it went.
create table network_scans (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    device_id   uuid not null,
    started_at  timestamptz not null,
    finished_at timestamptz not null,
    received_at timestamptz not null default now(),
    subnets     text[] not null default '{}' check (cardinality(subnets) <= 64),
    probed      integer not null default 0 check (probed between 0 and 1024),
    found       integer not null default 0 check (found >= 0),
    new_without_agent integer not null default 0 check (new_without_agent >= 0),
    icmp        boolean not null default false,
    error       text not null default '' check (char_length(error) <= 500),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

create index network_scans_device on network_scans (tenant_id, device_id, received_at desc);

alter table network_scans enable row level security;
alter table network_scans force row level security;

create policy tenant_isolation on network_scans
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on network_scans to dlp_app, dlp_system;

-- New sources: what a scan found, DHCP lease files, and the SCCM (ConfigMgr)
-- administration service.
alter table discovered_assets drop constraint if exists discovered_assets_source_check;
alter table discovered_assets add constraint discovered_assets_source_check
    check (source in ('csv', 'intune', 'jamf', 'entra', 'azure', 'aws', 'gcp', 'network', 'ldap',
                      'network_scan', 'dhcp', 'sccm'));

alter table discovery_sources drop constraint if exists discovery_sources_kind_check;
alter table discovery_sources add constraint discovery_sources_kind_check
    check (kind in ('entra', 'azure', 'aws', 'gcp', 'ldap', 'sccm'));
