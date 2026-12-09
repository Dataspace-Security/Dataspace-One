-- Distribution (PRD 35): Wake-on-LAN through a device on the same subnet,
-- and the nearest download source measured per site.

-- The network interfaces a device reports on its patch sync: the hardware
-- address and the IPv4 network it is on. Wake-on-LAN only ever sends a
-- magic packet for an address in this table, so a console user cannot make
-- an agent send packets for a machine that is not one of the workspace's
-- own devices.
create table patch_endpoint_nics (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    endpoint_id text not null,
    mac         text not null check (mac ~ '^[0-9a-f]{2}(:[0-9a-f]{2}){5}$'),
    cidr        text not null default '',
    updated_at  timestamptz not null default now(),
    primary key (tenant_id, endpoint_id, mac)
);

create index patch_endpoint_nics_cidr_idx on patch_endpoint_nics (tenant_id, cidr);

alter table patch_endpoint_nics enable row level security;
alter table patch_endpoint_nics force row level security;
create policy tenant_isolation on patch_endpoint_nics
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_endpoint_nics to dlp_app, dlp_system;

-- One wake request: which device was woken, through which device, and what
-- the waker answered.
create table patch_wake_requests (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    target_device uuid not null,
    waker_device  uuid not null,
    command_id    uuid,
    macs          jsonb not null default '[]',
    broadcast     text not null default '',
    reason        text not null default '',
    requested_by  text not null,
    state         text not null default 'sent' check (state in ('sent', 'done', 'failed')),
    error         text not null default '',
    created_at    timestamptz not null default now(),
    completed_at  timestamptz
);

create index patch_wake_requests_cmd_idx on patch_wake_requests (tenant_id, command_id);

alter table patch_wake_requests enable row level security;
alter table patch_wake_requests force row level security;
create policy tenant_isolation on patch_wake_requests
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_wake_requests to dlp_app, dlp_system;

-- The source a site's devices measured as nearest (best throughput, then
-- latency) among its relays, peers, the site mirror and the vendor. The
-- latest report wins; a device's grant carries it as a hint, and each
-- device also remembers its own measurement.
create table patch_site_sources (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    site        text not null,
    source      text not null check (source in ('relay', 'peer', 'mirror', 'vendor', 'central')),
    source_ref  text not null default '',
    latency_ms  int not null default 0,
    kbps        int not null default 0,
    measured_by text not null default '',
    measured_at timestamptz not null default now(),
    primary key (tenant_id, site)
);

alter table patch_site_sources enable row level security;
alter table patch_site_sources force row level security;
create policy tenant_isolation on patch_site_sources
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_site_sources to dlp_app, dlp_system;
