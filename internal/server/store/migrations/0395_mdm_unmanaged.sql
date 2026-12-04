-- Hostnames the last MDM read named that did not match any enrolled device.
-- Replaced on every successful read alongside mdm_posture. This is the honest
-- "seen in Intune/Jamf, not enrolled here" gap — not LAN ARP discovery.

create table mdm_unmanaged (
    tenant_id uuid not null references tenants (id) on delete cascade,
    hostname text not null,
    state text not null default '',
    os_version text not null default '',
    encrypted boolean,
    read_at timestamptz not null,
    primary key (tenant_id, hostname)
);

alter table mdm_unmanaged enable row level security;
alter table mdm_unmanaged force row level security;

create policy tenant_isolation on mdm_unmanaged
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on mdm_unmanaged to dlp_app, dlp_system;
