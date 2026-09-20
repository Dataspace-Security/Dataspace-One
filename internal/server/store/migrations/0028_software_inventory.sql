-- Installed software per device: the first slice of fleet visibility.
--
-- Unlike discovery_findings, a report here is always a complete snapshot, not
-- one batch of a scan that takes hours -- listing installed software is a
-- single, fast, in-memory read (a registry key, a package manager query), not
-- a filesystem walk. So retirement needs no generation tracking the way
-- discovery's does: every report both upserts what is present and deletes
-- what the agent no longer sees, in the same transaction.

create table device_software (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    device_id   uuid not null,

    name        text not null,
    version     text not null default '',
    publisher   text not null default '',

    first_seen  timestamptz not null default now(),
    last_seen   timestamptz not null default now(),

    unique (tenant_id, id),
    -- One row per (device, name, version), not per (device, name): a version
    -- upgrade is visibly a new entry with its own first_seen, rather than a
    -- silent overwrite that loses when the previous version was actually
    -- installed -- the same reasoning discovery_findings applies to first_seen
    -- surviving a rescan.
    unique (tenant_id, device_id, name, version),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

-- The fleet questions: "what is on this device", and "who has this installed"
-- (the second is what turns a single CVE into a scoped remediation list rather
-- than a fleet-wide fire drill).
create index device_software_device_idx on device_software (tenant_id, device_id, name);
create index device_software_name_idx on device_software (tenant_id, name);

alter table device_software enable row level security;
alter table device_software force row level security;

create policy tenant_isolation on device_software
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on device_software to dlp_app, dlp_system;

-- When each device last reported its installed software, mirroring
-- last_scan_at for discovery -- so the console can say an inventory is current
-- rather than assume it because a row exists.
alter table devices add column last_software_report_at timestamptz;
