-- Two-person approvals for patch packages.
--
-- A package needs a configurable number of distinct approvers before it can
-- be published. Separation of duties is enforced in the service layer
-- (deploy_approval.go); the schema keeps one row per (package, approver).
--
-- Ported from the SQLite `package_approvals` table (internal/patch/store/users.go).
-- It becomes tenant-scoped with a composite FK to patch_packages so an
-- approval can never attach to another tenant's package.
--
-- The matching patch_deployment_approvals table lives in 0067 alongside
-- patch_deployments: its composite FK references that table, which must exist
-- first (migrations apply in filename order).

create table patch_package_approvals (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    package_id text not null,
    approver   text not null,
    reason     text not null,
    at         timestamptz not null default now(),

    primary key (tenant_id, package_id, approver),
    foreign key (tenant_id, package_id)
        references patch_packages (tenant_id, package_id) on delete cascade
);

alter table patch_package_approvals enable row level security;
alter table patch_package_approvals force row level security;

create policy tenant_isolation on patch_package_approvals
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_package_approvals to dlp_app, dlp_system;
