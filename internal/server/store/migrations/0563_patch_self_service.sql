-- Software deployment (PRD 42): the self-service catalogue, required and
-- available assignments by group, and dependencies between packages.

-- An app an administrator published from the package catalogue. Only an
-- approved package may be published; end users see it when an "available"
-- assignment reaches their device's group.
create table patch_catalogue_apps (
    id                uuid primary key,
    tenant_id         uuid not null references tenants (id) on delete cascade,
    package_id        text not null,
    name              text not null check (length(btrim(name)) between 1 and 120),
    description       text not null default '' check (length(description) <= 2000),
    category          text not null default '' check (length(category) <= 60),
    requires_approval boolean not null default false,
    published_by      text not null,
    published_at      timestamptz not null default now(),
    retired_at        timestamptz,
    unique (tenant_id, package_id)
);

alter table patch_catalogue_apps enable row level security;
alter table patch_catalogue_apps force row level security;
create policy tenant_isolation on patch_catalogue_apps
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_catalogue_apps to dlp_app, dlp_system;

-- Who gets an app. group_id null is every device. 'required' installs it
-- through a deployment (which waits for approval like any other);
-- 'available' lists it for end users to install themselves.
create table patch_app_assignments (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    app_id        uuid not null references patch_catalogue_apps (id) on delete cascade,
    group_id      uuid,
    intent        text not null check (intent in ('required', 'available')),
    deployment_id text not null default '',
    created_by    text not null,
    created_at    timestamptz not null default now()
);

create unique index patch_app_assignments_uniq on patch_app_assignments
    (tenant_id, app_id, coalesce(group_id, '00000000-0000-0000-0000-000000000000'::uuid));

alter table patch_app_assignments enable row level security;
alter table patch_app_assignments force row level security;
create policy tenant_isolation on patch_app_assignments
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_app_assignments to dlp_app, dlp_system;

-- An end user's request to install an available app on their device.
create table patch_app_requests (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    app_id        uuid not null references patch_catalogue_apps (id) on delete cascade,
    device_id     uuid not null,
    requested_by  text not null default '',
    note          text not null default '' check (length(note) <= 500),
    state         text not null default 'pending'
        check (state in ('pending', 'approved', 'rejected', 'deploying', 'failed')),
    deployment_id text not null default '',
    decided_by    text not null default '',
    decision_note text not null default '',
    created_at    timestamptz not null default now(),
    decided_at    timestamptz
);

create index patch_app_requests_state_idx on patch_app_requests (tenant_id, state, created_at);

alter table patch_app_requests enable row level security;
alter table patch_app_requests force row level security;
create policy tenant_isolation on patch_app_requests
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_app_requests to dlp_app, dlp_system;

-- Package X needs package Y first. The dispatcher holds an install of X on a
-- device until Y is installed there (or verified, or not applicable), so a
-- chain of packages installs in order.
create table patch_package_dependencies (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    package_id text not null,
    depends_on text not null,
    created_by text not null default '',
    created_at timestamptz not null default now(),
    primary key (tenant_id, package_id, depends_on),
    check (package_id <> depends_on)
);

alter table patch_package_dependencies enable row level security;
alter table patch_package_dependencies force row level security;
create policy tenant_isolation on patch_package_dependencies
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_package_dependencies to dlp_app, dlp_system;
