-- Servers (PRD 13): clusters, dependencies between servers, and
-- cluster-aware rolling patch runs. A device is a server when it is tagged
-- server (device_remote_tags, 0115); the tables below hang off devices.

-- A cluster: members patched one at a time, never leaving fewer than
-- min_healthy members in service. Health checks run on each member after its
-- update (the patch ticket's fixed checks); the pre and post hooks are
-- signed library scripts run on the member being patched (drain it from the
-- load balancer, put it back).
create table server_clusters (
    id                   uuid primary key,
    tenant_id            uuid not null references tenants (id) on delete cascade,
    name                 text not null check (length(name) between 1 and 100),
    min_healthy          integer not null default 1 check (min_healthy between 0 and 1000),
    health_checks        jsonb not null default '[]' check (jsonb_typeof(health_checks) = 'array'),
    pre_hook_script_id   uuid,
    post_hook_script_id  uuid,
    hook_timeout_minutes integer not null default 30 check (hook_timeout_minutes between 1 and 240),
    created_by           text not null default '',
    created_at           timestamptz not null default now(),
    unique (tenant_id, id),
    unique (tenant_id, name)
);

create table server_cluster_members (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    cluster_id uuid not null,
    device_id  uuid not null,
    position   integer not null default 0,
    primary key (tenant_id, cluster_id, device_id),
    foreign key (tenant_id, cluster_id) references server_clusters (tenant_id, id) on delete cascade,
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

-- A declared dependency: from_device needs to_device (on port, for a
-- service). Observed dependencies are derived on read from what servers
-- report (device_connections against device_listeners, 0570) and are not
-- stored.
create table server_dependencies (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    from_device uuid not null,
    to_device   uuid not null,
    port        integer check (port is null or port between 1 and 65535),
    service     text not null default '' check (length(service) <= 100),
    created_by  text not null default '',
    created_at  timestamptz not null default now(),
    check (from_device <> to_device),
    foreign key (tenant_id, from_device) references devices (tenant_id, id) on delete cascade,
    foreign key (tenant_id, to_device) references devices (tenant_id, id) on delete cascade
);
create unique index server_dependencies_edge on server_dependencies (tenant_id, from_device, to_device, coalesce(port, 0));

-- A rolling run patches one cluster with one package through one patch
-- deployment whose rings are its members in order, behind an empty first
-- ring the run holds until the first member is drained.
create table rolling_runs (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    cluster_id    uuid not null,
    package_id    text not null,
    deployment_id text not null,
    state         text not null default 'pending_approval' check (state in
                    ('pending_approval', 'running', 'waiting_healthy', 'paused', 'completed', 'cancelled')),
    current_index integer not null default 0,
    reason        text not null check (length(reason) between 1 and 500),
    detail        text not null default '' check (length(detail) <= 2000),
    created_by    text not null default '',
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),
    lease_until   timestamptz,
    unique (tenant_id, id),
    foreign key (tenant_id, cluster_id) references server_clusters (tenant_id, id) on delete cascade
);
create index rolling_runs_active on rolling_runs (state) where state in ('pending_approval', 'running', 'waiting_healthy');

create table rolling_run_steps (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    run_id      uuid not null,
    position    integer not null,
    device_id   uuid not null,
    state       text not null default 'pending' check (state in
                  ('pending', 'draining', 'patching', 'undraining', 'done', 'failed')),
    pre_run_id  uuid,
    post_run_id uuid,
    started_at  timestamptz,
    finished_at timestamptz,
    detail      text not null default '' check (length(detail) <= 2000),
    primary key (tenant_id, run_id, position),
    foreign key (tenant_id, run_id) references rolling_runs (tenant_id, id) on delete cascade,
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

do $$
declare t text;
begin
    foreach t in array array['server_clusters', 'server_cluster_members', 'server_dependencies',
                             'rolling_runs', 'rolling_run_steps']
    loop
        execute format('alter table %I enable row level security', t);
        execute format('alter table %I force row level security', t);
        execute format('create policy tenant_isolation on %I using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant())', t);
        execute format('grant select, insert, update, delete on %I to dlp_app, dlp_system', t);
    end loop;
end $$;
