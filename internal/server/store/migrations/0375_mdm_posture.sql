-- One MDM connection per workspace, and the posture the last read
-- matched to a device by hostname. The token is sealed. A read replaces
-- the previous matches; a failed read does not.

create table mdm_connection (
    tenant_id uuid primary key references tenants (id) on delete cascade,
    kind text not null,
    base_url text not null,
    token_sealed bytea not null,
    connected_at timestamptz not null,
    last_read_at timestamptz,
    last_error text not null default '',
    read_count integer not null default 0,
    constraint mdm_connection_kind check (kind in ('intune', 'jamf'))
);

alter table mdm_connection enable row level security;
alter table mdm_connection force row level security;

create policy tenant_isolation on mdm_connection
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on mdm_connection to dlp_app, dlp_system;

create table mdm_posture (
    tenant_id uuid not null references tenants (id) on delete cascade,
    device_id uuid not null references devices (id) on delete cascade,
    state text not null,
    os_version text not null,
    encrypted boolean,
    read_at timestamptz not null,
    primary key (tenant_id, device_id)
);

alter table mdm_posture enable row level security;
alter table mdm_posture force row level security;

create policy tenant_isolation on mdm_posture
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on mdm_posture to dlp_app, dlp_system;
