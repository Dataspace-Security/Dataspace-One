-- Configuration baselines (PRD 7.20).
--
-- A baseline is a named set of rules for one OS (internal/baseline): checks
-- from the agent's fixed catalogue with a threshold where one applies. Every
-- device of that OS (or of one device group) evaluates the enabled rules and
-- reports the result; a change of result is kept as drift. A remediation is
-- a configuration change an administrator approves for one device and one
-- rule; it reaches the device in the signed ops document, and the device
-- reports what it did, keeping the previous value so the change can be
-- rolled back.
--
-- These are configuration findings, never patches (Rule 12): nothing here
-- touches the patch catalogue, deployments or patch compliance.

create table config_baselines (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    name            text not null check (length(name) between 1 and 120),
    os              text not null check (os in ('windows', 'linux', 'macos')),
    -- [{id, value}]: rule ids from the catalogue and their thresholds.
    rules           jsonb not null default '[]',
    enabled         boolean not null default true,
    -- 'level1' for a copy of the built-in Level 1 set, '' for a custom one.
    builtin         text not null default '' check (builtin in ('', 'level1')),
    -- Null: every device of the OS; otherwise one device group.
    device_group_id uuid,
    created_by      text not null default '',
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, name)
);

-- The latest result of each rule on each device.
create table config_baseline_results (
    tenant_id    uuid not null references tenants (id) on delete cascade,
    device_id    uuid not null,
    rule_id      text not null,
    status       text not null check (status in ('pass', 'fail', 'error', 'not_applicable')),
    observed     text not null default '',
    checked_at   timestamptz not null,
    -- When the rule entered this status: how long a failure has lasted.
    status_since timestamptz not null,

    primary key (tenant_id, device_id, rule_id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

-- Drift: every change of a rule's result on a device, append-only.
create table config_baseline_drift (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    device_id   uuid not null,
    rule_id     text not null,
    from_status text not null,
    to_status   text not null,
    observed    text not null default '',
    at          timestamptz not null,

    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);
create index config_baseline_drift_at on config_baseline_drift (tenant_id, at desc);
create index config_baseline_drift_device on config_baseline_drift (tenant_id, device_id, at desc);

-- Remediations and their rollbacks, each approved by an administrator.
create table config_remediations (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    device_id   uuid not null,
    rule_id     text not null,
    action      text not null check (action in ('remediate', 'rollback')),
    value       integer not null default 0,
    -- approved: in the device's ops document until the device reports.
    state       text not null default 'approved'
                check (state in ('approved', 'applied', 'failed', 'rolled_back', 'not_possible')),
    approved_by text not null,
    approved_at timestamptz not null default now(),
    reason      text not null default '',
    -- For a rollback: the remediation it undoes.
    rolls_back  uuid,
    detail      text not null default '',
    previous    text not null default '',
    done_at     timestamptz,

    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);
create index config_remediations_open on config_remediations (tenant_id, device_id) where state = 'approved';

alter table config_baselines enable row level security;
alter table config_baselines force row level security;
create policy tenant_isolation on config_baselines
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());

alter table config_baseline_results enable row level security;
alter table config_baseline_results force row level security;
create policy tenant_isolation on config_baseline_results
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());

alter table config_baseline_drift enable row level security;
alter table config_baseline_drift force row level security;
create policy tenant_isolation on config_baseline_drift
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());

alter table config_remediations enable row level security;
alter table config_remediations force row level security;
create policy tenant_isolation on config_remediations
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on config_baselines, config_baseline_results, config_remediations to dlp_app, dlp_system;
-- Drift is a record: rows are added, never changed.
grant select, insert on config_baseline_drift to dlp_app, dlp_system;
