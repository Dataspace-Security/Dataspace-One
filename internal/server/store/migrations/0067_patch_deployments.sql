-- Patch fleet: endpoints, deployments, their per-endpoint targets, and the
-- approved scope fixed at activation.
--
-- These four tables carry the staged-rollout engine (rings, auto-pause on a
-- failure threshold, auto-advance, revoke-cancels-deployments) and
-- verification-by-evidence that live in internal/patch/store/deployments.go,
-- catalog.go and deploy_scope.go. Everything here is ported verbatim from the
-- SQLite schema: base columns from internal/patch/store/db.go plus the additive
-- columns from internal/patch/store/migrate.go. Text PRIMARY KEYs become
-- tenant-scoped business keys behind a uuid id, and every cross-table reference
-- is a composite FK carrying tenant_id so it cannot point across tenants.
--
-- This file also creates patch_deployment_approvals (the companion of
-- patch_package_approvals in 0066): its composite FK needs patch_deployments to
-- exist first, and migrations apply in filename order.

create table patch_endpoints (
    id                            uuid primary key,
    tenant_id                     uuid not null references tenants (id) on delete cascade,
    endpoint_id                   text not null,
    hostname                      text not null,
    os                            text not null,
    os_version                    text not null,
    build                         bigint not null,
    arch                          text not null,
    groups                        text not null,
    site                          text not null,
    owner                         text not null default '',
    criticality                   text not null default '',
    last_seen                     text not null,
    inventory_at                  text not null default '',
    reboot_pending                int not null default 0,
    agent_version                 text not null,
    enrolled_at                   text not null,
    secret_hash                   text not null,
    inventory                     text not null default '[]',
    -- Additive columns (internal/patch/store/migrate.go).
    cert_serial                   text not null default '',
    cert_not_after                text not null default '',
    prev_cert_serial              text not null default '',
    retired_at                    text not null default '',
    retired_reason                text not null default '',
    edition                       text not null default '',
    reboot_requested_at           text not null default '',
    hardware                      jsonb not null default '{}',
    reboot_override_deployment_id text not null default '',
    reboot_override_by            text not null default '',

    unique (tenant_id, id),
    unique (tenant_id, endpoint_id),
    unique (tenant_id, secret_hash)
);
create index patch_endpoints_tenant_idx on patch_endpoints (tenant_id);

alter table patch_endpoints enable row level security;
alter table patch_endpoints force row level security;

create policy tenant_isolation on patch_endpoints
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_endpoints to dlp_app, dlp_system;

create table patch_deployments (
    id                 uuid primary key,
    tenant_id          uuid not null references tenants (id) on delete cascade,
    deployment_id      text not null,
    package_id         text not null,
    name               text not null,
    state              text not null,
    emergency          boolean not null default false,
    justification      text not null,
    rings              jsonb not null default '[]',
    current_ring       int not null,
    max_failure_pct    int not null,
    max_retries        int not null,
    window_start       text not null,
    window_end         text not null,
    created_by         text not null,
    created_at         text not null,
    updated_at         text not null,
    state_reason       text not null default '',
    -- Additive columns (internal/patch/store/migrate.go).
    deadline           text not null default '',
    max_concurrent     int not null default 0,
    reboot_policy      text not null default 'never',
    ignore_windows     boolean not null default false,
    health_checks      jsonb not null default '[]',
    operation          text not null default 'install',
    auto_advance       boolean not null default false,
    keep_apps_open     boolean not null default true,
    approvals_required int not null default 0,
    rejected_by        text not null default '',
    rejected_at        text not null default '',
    activated_at       text not null default '',
    scope_at           text not null default '',

    unique (tenant_id, id),
    unique (tenant_id, deployment_id)
);
create index patch_deployments_tenant_idx on patch_deployments (tenant_id);

alter table patch_deployments enable row level security;
alter table patch_deployments force row level security;

create policy tenant_isolation on patch_deployments
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_deployments to dlp_app, dlp_system;

create table patch_targets (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    deployment_id text not null,
    endpoint_id   text not null,
    package_id    text not null,
    ring          int not null,
    state         text not null,
    attempts      int not null default 0,
    detail        text not null default '',
    exit_code     int not null default 0,
    updated_at    text not null,
    -- Additive columns (internal/patch/store/migrate.go).
    leased_until  text not null default '',
    health        text not null default '',
    health_detail text not null default '',
    busy_tries    int not null default 0,
    evidence      text not null default '',

    primary key (tenant_id, deployment_id, endpoint_id),
    foreign key (tenant_id, deployment_id)
        references patch_deployments (tenant_id, deployment_id) on delete cascade,
    foreign key (tenant_id, endpoint_id)
        references patch_endpoints (tenant_id, endpoint_id) on delete cascade
);
create index patch_targets_endpoint_idx on patch_targets (tenant_id, endpoint_id);
create index patch_targets_ring_idx on patch_targets (tenant_id, deployment_id, ring, state);
-- Network limits count downloads in flight across the fleet (netlimits.go).
create index patch_targets_state_idx on patch_targets (tenant_id, state, leased_until);

alter table patch_targets enable row level security;
alter table patch_targets force row level security;

create policy tenant_isolation on patch_targets
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_targets to dlp_app, dlp_system;

-- A deployment's approved endpoint set, fixed when its last approval activates
-- it (deploy_scope.go). in_scope false records an endpoint that joined a ring
-- group after approval and was deliberately left out.
create table patch_deployment_scope (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    deployment_id text not null,
    endpoint_id   text not null,
    in_scope      boolean not null,
    at            text not null,

    primary key (tenant_id, deployment_id, endpoint_id),
    foreign key (tenant_id, deployment_id)
        references patch_deployments (tenant_id, deployment_id) on delete cascade
);

alter table patch_deployment_scope enable row level security;
alter table patch_deployment_scope force row level security;

create policy tenant_isolation on patch_deployment_scope
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_deployment_scope to dlp_app, dlp_system;

-- Two-person approvals for deployments and rollbacks (companion of
-- patch_package_approvals in 0066). Distinct approvers who are not the creator
-- must approve before a deployment activates (deploy_approval.go).
create table patch_deployment_approvals (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    deployment_id text not null,
    approver      text not null,
    reason        text not null,
    at            timestamptz not null default now(),

    primary key (tenant_id, deployment_id, approver),
    foreign key (tenant_id, deployment_id)
        references patch_deployments (tenant_id, deployment_id) on delete cascade
);

alter table patch_deployment_approvals enable row level security;
alter table patch_deployment_approvals force row level security;

create policy tenant_isolation on patch_deployment_approvals
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_deployment_approvals to dlp_app, dlp_system;
