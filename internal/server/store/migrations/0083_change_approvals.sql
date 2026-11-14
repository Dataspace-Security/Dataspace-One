-- Two-person change approval for high-risk tenant actions (FEAT-004).
-- UNVERIFIED: written on a host with no Go toolchain or Postgres; CI applies it.
--
-- change_approval_settings says, per action, whether the action applies
-- directly ('direct') or must be requested by one person and approved by a
-- DIFFERENT person ('two_person'). change_approvals holds the requests.
--
-- Decisions recorded here:
--   * The default is 'direct' (and no row means 'direct'), so nothing changes
--     until a tenant opts in.
--   * 'enforcement.disable' is the panic button (ADR-0004 control 4). Setting
--     it to two_person is allowed but delays the panic path by one approver;
--     the console and docs must say so. RE-enabling enforcement is never
--     gated and never appears here.
--   * 'billing.change' is the tenant-reachable plan/seat change that feeds
--     tenant_entitlements (0072). The superadmin plane changes entitlements
--     with one shared platform token and no user identity, so it cannot be
--     two-person; it stays covered by platform_audit.
--   * no_self_approval is enforced here as well as in Go: whoever requested a
--     change can never be the row's decided_by.
--   * 'approved_apply_failed' is for an action that cannot run inside the
--     deciding transaction (billing) and failed after the approval committed.
--
-- Tenant-scoped with FORCED per-tenant RLS, like every tenant table.

create table change_approval_settings (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    action     text not null check (action in ('enforcement.disable', 'retention.change', 'billing.change')),
    mode       text not null default 'direct' check (mode in ('direct', 'two_person')),
    updated_by uuid,
    updated_at timestamptz not null default now(),

    primary key (tenant_id, action)
);

create table change_approvals (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    id            uuid not null,
    action        text not null check (action in ('enforcement.disable', 'retention.change', 'billing.change')),
    params        jsonb not null,
    reason        text not null check (length(btrim(reason)) >= 10),
    requested_by  uuid not null,
    requested_at  timestamptz not null default now(),
    expires_at    timestamptz not null,
    status        text not null default 'pending'
                  check (status in ('pending', 'approved', 'denied', 'expired', 'cancelled', 'approved_apply_failed')),
    decided_by    uuid,
    decided_at    timestamptz,
    decision_note text,

    primary key (tenant_id, id),
    constraint no_self_approval check (decided_by is null or decided_by <> requested_by),
    foreign key (tenant_id, requested_by) references users (tenant_id, id) on delete cascade,
    foreign key (tenant_id, decided_by) references users (tenant_id, id) on delete set null (decided_by)
);

create index change_approvals_status_idx on change_approvals (tenant_id, status, requested_at desc);

alter table change_approval_settings enable row level security;
alter table change_approval_settings force row level security;

create policy tenant_isolation on change_approval_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

alter table change_approvals enable row level security;
alter table change_approvals force row level security;

create policy tenant_isolation on change_approvals
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on change_approval_settings, change_approvals to dlp_app, dlp_system;
