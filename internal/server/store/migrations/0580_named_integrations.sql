-- PRD Part D 20: the named integrations the gap audit listed as missing.
--
--   1. SIEM destinations gain three kinds: Elastic (the Elasticsearch bulk
--      API into an Elastic Agent style data stream, API key auth), QRadar
--      (LEEF over syslog) and Wazuh (decoder-friendly JSON over syslog to the
--      manager's remote listener). Same table, same forwarder, same cursor.
--
--   2. Ticketing destinations gain Freshservice and Zendesk, native clients
--      like ServiceNow and Jira: the record's key comes back, and its status
--      is read back to resolve or annotate the incident.
--
--   3. tool_connections: connections to tools DSS One reads from rather than
--      sends to -- EDR (Microsoft Defender for Endpoint, CrowdStrike Falcon,
--      SentinelOne), hypervisors (VMware vCenter, Proxmox VE, and Hyper-V as
--      reported by agents on the hosts) and monitoring (Zabbix). Each has its
--      sealed credential, a schedule, a lease (so two replicas never sync one
--      connection at once) and its health for the console.
--
--   4. tool_assets: what a connection read -- EDR hosts with their risk and
--      open alerts, VMs and hypervisor hosts -- each mapped, where it can be,
--      to a DSS One device by serial, MAC or hostname.
--
--   5. edr_actions: containment requested through an EDR (isolate, contain,
--      disconnect from network). Every one waits for a second person through
--      change approval (the edr.response action, added below, always
--      two-person) and is recorded here with what the vendor answered.

-- 1. SIEM kinds ----------------------------------------------------------------

alter table siem_destinations drop constraint siem_destinations_kind_check;
alter table siem_destinations add constraint siem_destinations_kind_check
    check (kind in ('syslog_tcp', 'syslog_tls', 'webhook', 'splunk_hec', 'logscale_hec', 'sentinel',
                    'elastic', 'qradar', 'wazuh'));

-- 2. Ticketing kinds -----------------------------------------------------------

alter table ticketing_destinations drop constraint ticketing_destinations_kind_check;
alter table ticketing_destinations add constraint ticketing_destinations_kind_check
    check (kind in ('webhook', 'servicenow', 'jira_cloud', 'jira_dc', 'freshservice', 'zendesk'));

-- 3. Tool connections ----------------------------------------------------------

create table tool_connections (
    id        uuid primary key,
    tenant_id uuid not null references tenants (id) on delete cascade,
    kind      text not null
        constraint tool_connections_kind_check
            check (kind in ('mde', 'crowdstrike', 'sentinelone', 'vcenter', 'proxmox', 'hyperv', 'zabbix')),
    name      text not null
        constraint tool_connections_name_check check (name ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    -- The vendor's API base (or host:port for the Zabbix sender). Empty for
    -- Hyper-V, which is read from agents, not from a remote API.
    url       text not null default '',
    -- Non-secret settings (directory and client id, user name, realm, ...).
    config    jsonb not null default '{}',
    -- The sealed credential. Null for Hyper-V. Never returned by the API.
    secret_sealed bytea,
    enabled   boolean not null default true,
    -- EDR only: whether containment may be requested through this
    -- connection at all. Off by default; even on, every request waits for a
    -- second person.
    actions_enabled boolean not null default false,
    interval_minutes integer not null default 60
        constraint tool_connections_interval_check check (interval_minutes between 5 and 1440),

    next_run_at  timestamptz not null default now(),
    leased_by    text,
    leased_until timestamptz,

    health text not null default 'pending'
        constraint tool_connections_health_check check (health in ('pending', 'ok', 'failing')),
    last_test_at    timestamptz,
    last_sync_at    timestamptz,
    last_success_at timestamptz,
    last_error      text,
    consecutive_failures integer not null default 0,
    items_seen      integer not null default 0,
    items_mapped    integer not null default 0,

    created_at timestamptz not null default now(),
    created_by uuid,
    updated_at timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, name),
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by)
);

create index tool_connections_due_idx on tool_connections (next_run_at) where enabled;

alter table tool_connections enable row level security;
alter table tool_connections force row level security;
create policy tenant_isolation on tool_connections
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on tool_connections to dlp_app, dlp_system;

-- 4. Tool assets ---------------------------------------------------------------

create table tool_assets (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    connection_id uuid not null,
    -- The vendor's own id: an MDE machine id, a Falcon AID, a SentinelOne
    -- agent id, a vCenter moref, a Proxmox node/vmid, a Hyper-V VM GUID.
    external_id   text not null
        constraint tool_assets_external_id_len check (char_length(external_id) between 1 and 300),
    asset_kind    text not null
        constraint tool_assets_kind_check
            check (asset_kind in ('edr_host', 'vm', 'container', 'hypervisor_host')),
    hostname      text not null default '',
    serial        text not null default '',
    mac_address   text not null default '',
    ip_address    text not null default '',
    os            text not null default '',
    -- The vendor's power or sensor state ("poweredOn", "running", "online").
    state         text not null default '',
    -- EDR: the vendor's risk for the host, normalised.
    risk          text not null default ''
        constraint tool_assets_risk_check check (risk in ('', 'none', 'low', 'medium', 'high', 'critical')),
    open_alerts   integer not null default 0,
    -- Bounded vendor detail: alert titles and severities (EDR), VMware Tools
    -- version and status, the hypervisor host (VMs). Never file contents.
    details       jsonb not null default '{}',
    -- The DSS One device this is, and what matched it.
    device_id     uuid,
    matched_by    text not null default ''
        constraint tool_assets_matched_by_check check (matched_by in ('', 'serial', 'mac', 'hostname')),
    seen_at       timestamptz not null default now(),
    primary key (tenant_id, connection_id, external_id),
    foreign key (tenant_id, connection_id) references tool_connections (tenant_id, id) on delete cascade
);

create index tool_assets_device_idx on tool_assets (tenant_id, device_id) where device_id is not null;

alter table tool_assets enable row level security;
alter table tool_assets force row level security;
create policy tenant_isolation on tool_assets
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on tool_assets to dlp_app, dlp_system;

-- 5. EDR actions ---------------------------------------------------------------

create table edr_actions (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    connection_id uuid not null,
    external_id   text not null,
    device_id     uuid,
    hostname      text not null default '',
    action        text not null
        constraint edr_actions_action_check check (action in ('isolate', 'release')),
    status        text not null default 'pending'
        constraint edr_actions_status_check check (status in ('pending', 'sent', 'failed', 'denied')),
    approval_id   uuid,
    reason        text not null default '',
    requested_by  uuid,
    approved_by   uuid,
    vendor_ref    text not null default '',
    error         text not null default '',
    created_at    timestamptz not null default now(),
    done_at       timestamptz,
    unique (tenant_id, id),
    foreign key (tenant_id, connection_id) references tool_connections (tenant_id, id) on delete cascade
);

create index edr_actions_connection_idx on edr_actions (tenant_id, connection_id, created_at desc);

alter table edr_actions enable row level security;
alter table edr_actions force row level security;
create policy tenant_isolation on edr_actions
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on edr_actions to dlp_app, dlp_system;

-- edr.response joins the change-approval actions. Only change_approvals: it
-- is always two-person and has no per-workspace setting to switch it off,
-- the way breakglass.activate is (0131).
do $$
declare
    def   text;
    act   constant text := 'edr.response';
begin
    select pg_get_constraintdef(c.oid) into def
    from pg_constraint c
    where c.conrelid = 'change_approvals'::regclass and c.conname = 'change_approvals_action_check';
    if def is null then
        raise exception 'change_approvals_action_check not found';
    end if;
    if position(act in def) = 0 then
        execute 'alter table change_approvals drop constraint change_approvals_action_check';
        execute 'alter table change_approvals add constraint change_approvals_action_check '
            || replace(def, 'ARRAY[', 'ARRAY[' || quote_literal(act) || '::text, ');
    end if;
end $$;
