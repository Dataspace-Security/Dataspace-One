-- Data at rest.
--
-- Separate from events on purpose. An event is a fact about a moment and is
-- appended; a finding is a statement about the present and is replaced. Putting
-- findings in the events table would make it grow with the size of the fleet's
-- filesystems rather than with activity, and would fire incident correlation on
-- every file sitting quietly on a disk.

create table discovery_findings (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    device_id   uuid not null,

    path        text not null,
    size_bytes  bigint not null default 0,
    modified_at timestamptz,

    label       text not null,
    -- Detector name to count, as reported. No values.
    matches     jsonb not null default '{}'::jsonb,
    -- Exact-match hits: [{dataset, records, fields}].
    datasets    jsonb not null default '[]'::jsonb,
    truncated   boolean not null default false,

    -- The scan that last saw this file. A generation that completes retires
    -- everything older on that device, which is how a deleted file leaves the
    -- inventory without the agent having to remember it was ever there.
    generation  text not null,
    first_seen  timestamptz not null default now(),
    last_seen   timestamptz not null default now(),

    unique (tenant_id, id),
    -- One row per file per device. Re-scanning updates rather than appends.
    unique (tenant_id, device_id, path),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

-- The inventory queries: "what is restricted", and "what is on this device".
create index discovery_findings_label_idx
    on discovery_findings (tenant_id, label, last_seen desc);
create index discovery_findings_device_idx
    on discovery_findings (tenant_id, device_id, path);

alter table discovery_findings enable row level security;
alter table discovery_findings force row level security;

create policy tenant_isolation on discovery_findings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on discovery_findings to dlp_app, dlp_system;

-- When each device last finished a scan, so the console can say whether an
-- inventory is current or three weeks stale. A device that stopped scanning is
-- as interesting as one that stopped reporting.
alter table devices add column last_scan_at timestamptz;
alter table devices add column last_scan_findings integer not null default 0;
