-- Migration 0357: auto-download policy and two-person pending changes (A3, G-30).

create table patch_acq_policies (
    tenant_id            uuid primary key references tenants (id) on delete cascade,
    version              int not null default 1,
    policy               jsonb not null default '{}',
    sha256               text not null default '',
    edited_by            text not null default '',
    edited_at            text not null default '',
    signature            jsonb,
    run_now_requested_at text not null default '',
    run_now_requested_by text not null default '',
    updated_at           timestamptz not null default now()
);

alter table patch_acq_policies enable row level security;
alter table patch_acq_policies force row level security;

create policy tenant_isolation on patch_acq_policies
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_acq_policies to dlp_app, dlp_system;

create table patch_acq_policy_pending (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    base_version int not null default 0,
    policy       jsonb not null default '{}',
    sha256       text not null default '',
    reason       text not null default '',
    proposed_by  text not null default '',
    proposed_at  timestamptz not null default now(),
    state        text not null default 'pending'
        check (state in ('pending','approved','rejected')),
    decided_by   text not null default '',
    decided_at   timestamptz,

    unique (tenant_id, id)
);

alter table patch_acq_policy_pending enable row level security;
alter table patch_acq_policy_pending force row level security;

create policy tenant_isolation on patch_acq_policy_pending
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_acq_policy_pending to dlp_app, dlp_system;

create index patch_acq_policy_pending_tenant_state_idx
    on patch_acq_policy_pending (tenant_id, state);
