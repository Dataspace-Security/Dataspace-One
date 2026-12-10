-- PRD 7.17 / 14 Kubernetes: cluster connections (API server address and a
-- service-account token, read-only unless an owner allowed the
-- maintenance writes), the last inventory read, the image digests seen
-- running (for container remediation tracking), and rolling node
-- maintenance runs.

create table k8s_clusters (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    id            uuid not null,
    name          text not null check (char_length(btrim(name)) between 1 and 100),
    api_url       text not null check (api_url ~ '^https://[^/?#@ ]+$'),
    ca_pem        text not null default '' check (char_length(ca_pem) <= 20000),
    token_sealed  bytea not null,
    -- Cordon, uncordon and eviction are allowed only when true; the token
    -- must also hold the RBAC for them in the cluster.
    write_enabled boolean not null default false,
    inventory     jsonb,
    last_read_at  timestamptz,
    last_error    text not null default '' check (char_length(last_error) <= 500),
    created_by    uuid,
    created_at    timestamptz not null default now(),
    primary key (tenant_id, id),
    unique (tenant_id, name)
);

alter table k8s_clusters enable row level security;
alter table k8s_clusters force row level security;
create policy tenant_isolation on k8s_clusters
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on k8s_clusters to dlp_app, dlp_system;

create table k8s_running_images (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    cluster_id uuid not null,
    ref        text not null,
    digest     text not null default '',
    namespace  text not null,
    image      text not null,
    pods       integer not null check (pods >= 0),
    seen_at    timestamptz not null,
    primary key (tenant_id, cluster_id, image, digest, namespace),
    foreign key (tenant_id, cluster_id) references k8s_clusters (tenant_id, id) on delete cascade
);
create index k8s_running_images_ref_idx on k8s_running_images (tenant_id, ref);

alter table k8s_running_images enable row level security;
alter table k8s_running_images force row level security;
create policy tenant_isolation on k8s_running_images
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on k8s_running_images to dlp_app, dlp_system;

-- A maintenance run: its state is the k8s.Run document. Approved by a
-- second person before any node is touched.
create table k8s_maintenance_runs (
    tenant_id       uuid not null references tenants (id) on delete cascade,
    id              uuid not null,
    cluster_id      uuid not null,
    state           text not null check (state in ('awaiting_approval', 'running', 'paused', 'completed', 'cancelled', 'rejected')),
    run             jsonb not null,
    requested_by    uuid not null,
    requested_email text not null default '',
    approved_by     uuid,
    approved_email  text not null default '',
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),
    primary key (tenant_id, id),
    foreign key (tenant_id, cluster_id) references k8s_clusters (tenant_id, id) on delete cascade,
    constraint k8s_maintenance_second_person check (approved_by is null or approved_by <> requested_by)
);
-- One active run per cluster: two runs draining nodes at once is exactly
-- the "one node at a time" rule broken.
create unique index k8s_maintenance_active_idx on k8s_maintenance_runs (tenant_id, cluster_id)
    where state in ('awaiting_approval', 'running', 'paused');

alter table k8s_maintenance_runs enable row level security;
alter table k8s_maintenance_runs force row level security;
create policy tenant_isolation on k8s_maintenance_runs
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on k8s_maintenance_runs to dlp_app, dlp_system;
