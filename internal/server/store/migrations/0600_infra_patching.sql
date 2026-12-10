-- Infrastructure patching (PRD 7.10 databases, 7.11 web servers and
-- middleware, 7.14 CPU microcode, 7.15 hypervisors, 7.16 network devices).
-- internal/server/infrapatch reads these.
--
-- Servers report what they run (agent inventory kinds infra_db, infra_web,
-- microcode, hypervisor, plus the packages those come in). Network devices
-- and hypervisor managers are not agents: they are registered here as
-- targets with a sealed credential and read through the vendor's own API.
-- A vendor's security releases are catalogue rows (entered or imported from
-- a feed document); a version below a release's fixed_in is exposed to its
-- CVEs.
--
-- A change to any of it is an infra_changes row: always approved by a
-- second person (never the requester, never an API token), run only inside
-- a named maintenance window, with a declared recovery method -- and no
-- claim that every change can be rolled back. Every step is audited.

create table infra_advisories (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    -- A product key from internal/server/infrapatch (postgresql, nginx,
    -- microcode, esxi, fortios, panos, iosxe ...).
    product       text not null check (length(product) between 1 and 60),
    -- Narrows the entry: a CPU signature for microcode
    -- (GenuineIntel-6-140-1), a release train ("16" for PostgreSQL 16.x),
    -- or '' for every version of the product.
    platform      text not null default '' check (length(platform) <= 80),
    -- Versions from affected_from (inclusive, '' = any) up to fixed_in
    -- (exclusive) are affected.
    affected_from text not null default '' check (length(affected_from) <= 40),
    fixed_in      text not null check (length(fixed_in) between 1 and 40),
    cves          text[] not null default '{}',
    severity      text not null default 'unknown'
        check (severity in ('critical', 'high', 'medium', 'low', 'unknown')),
    title         text not null default '' check (length(title) <= 200),
    url           text not null default '' check (length(url) <= 500),
    source        text not null default 'catalogue' check (source in ('catalogue', 'feed')),
    created_by    text not null default '',
    created_at    timestamptz not null default now(),

    unique (tenant_id, product, platform, affected_from, fixed_in)
);

-- A group of servers patched in a declared order: replicas or nodes one at
-- a time, then the primary last after a failover step from the script
-- library. members: [{device_id, role: primary|replica|node, order}].
create table infra_clusters (
    id                 uuid primary key,
    tenant_id          uuid not null references tenants (id) on delete cascade,
    name               text not null check (length(name) between 1 and 120),
    product            text not null check (length(product) between 1 and 60),
    category           text not null check (category in ('database', 'web', 'hypervisor')),
    members            jsonb not null default '[]',
    created_by         text not null default '',
    created_at         timestamptz not null default now(),
    updated_at         timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, name)
);

-- Network devices and hypervisor managers reached through their vendor API.
create table infra_targets (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    kind          text not null
        check (kind in ('fortigate', 'panos', 'iosxe', 'ssh', 'vcenter', 'proxmox')),
    category      text not null check (category in ('network', 'hypervisor')),
    role          text not null default 'other'
        check (role in ('firewall', 'switch', 'router', 'access_point', 'load_balancer',
                        'wireless_controller', 'manager', 'other')),
    name          text not null check (length(name) between 1 and 120),
    -- host or host:port; validated and dialled through the address policy.
    address       text not null check (length(address) between 1 and 255),
    -- Non-secret settings: the pinned TLS certificate or SSH host key, the
    -- user name for SSH, the commands an SSH device answers.
    config        jsonb not null default '{}',
    -- The sealed credential (API token, API key, password). Never returned.
    secret_sealed bytea not null,
    version       text not null default '',
    model         text not null default '',
    serial        text not null default '',
    hostname      text not null default '',
    -- What the last read found beyond the version: available images,
    -- vCenter clusters and hosts, Proxmox nodes.
    facts         jsonb not null default '{}',
    last_read_at  timestamptz,
    last_error    text not null default '',
    created_by    text not null default '',
    created_at    timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, name)
);

-- Configuration backups of network devices: taken before every upgrade and
-- on demand. A configuration holds password hashes and pre-shared keys, so
-- the content is sealed like a credential and never listed; only its hash
-- and size are.
create table infra_config_backups (
    id             uuid primary key,
    tenant_id      uuid not null references tenants (id) on delete cascade,
    target_id      uuid not null,
    change_id      uuid,
    taken_at       timestamptz not null default now(),
    sha256         text not null,
    size_bytes     integer not null,
    content_sealed bytea not null,
    taken_by       text not null default '',
    reason         text not null default '',

    foreign key (tenant_id, target_id) references infra_targets (tenant_id, id) on delete cascade
);
create index infra_config_backups_target on infra_config_backups (tenant_id, target_id, taken_at desc);

-- One infrastructure change: what, where, when (window), how to recover,
-- who asked and who approved, and the generated steps with their state.
create table infra_changes (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    category        text not null
        check (category in ('database', 'web', 'microcode', 'hypervisor', 'network')),
    title           text not null check (length(title) between 3 and 200),
    product         text not null default '',
    target_version  text not null default '',
    cluster_id      uuid,
    device_ids      uuid[] not null default '{}',
    target_ids      uuid[] not null default '{}',
    -- The maintenance window (patch_maintenance_windows) every step waits for.
    window_id       uuid not null,
    -- {method, steps, limitations}: declared before approval (Rule 6, 14).
    recovery        jsonb not null,
    -- The script library entries the host steps run: precheck, patch,
    -- postcheck, failover, drain, resume, recovery.
    scripts         jsonb not null default '{}',
    probe_url       text not null default '',
    plan            jsonb not null default '[]',
    current_step    integer not null default 0,
    status          text not null default 'pending_approval'
        check (status in ('pending_approval', 'approved', 'running', 'waiting', 'succeeded',
                          'failed', 'halted', 'rejected', 'cancelled')),
    reason          text not null check (length(reason) between 10 and 1000),
    requested_by    text not null,
    requested_by_id uuid not null,
    approved_by     text not null default '',
    approved_by_id  uuid,
    approved_at     timestamptz,
    decision_note   text not null default '',
    error           text not null default '',
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),
    finished_at     timestamptz,

    -- The two-person rule, in the schema as well as in Go.
    constraint infra_changes_two_person check (approved_by_id is null or approved_by_id <> requested_by_id)
);
create index infra_changes_active on infra_changes (tenant_id, status) where status in ('approved', 'running', 'waiting');

alter table infra_advisories enable row level security;
alter table infra_advisories force row level security;
create policy tenant_isolation on infra_advisories
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());

alter table infra_clusters enable row level security;
alter table infra_clusters force row level security;
create policy tenant_isolation on infra_clusters
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());

alter table infra_targets enable row level security;
alter table infra_targets force row level security;
create policy tenant_isolation on infra_targets
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());

alter table infra_config_backups enable row level security;
alter table infra_config_backups force row level security;
create policy tenant_isolation on infra_config_backups
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());

alter table infra_changes enable row level security;
alter table infra_changes force row level security;
create policy tenant_isolation on infra_changes
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on infra_advisories, infra_clusters, infra_targets to dlp_app, dlp_system;
-- Backups are kept or deleted whole, never edited.
grant select, insert, delete on infra_config_backups to dlp_app, dlp_system;
-- A change is a record: it is updated as it runs, never deleted.
grant select, insert, update on infra_changes to dlp_app, dlp_system;
