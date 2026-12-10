-- Release channels (PRD 31): stable or beta, per workspace.
--
-- The channel decides which agent releases an update can be started with
-- (a beta agent build is refused on a stable workspace) and which entries
-- the console's "What changed" panel shows. Choosing beta needs the
-- operator's beta_release_channel flag (internal/server/flags) as well as
-- the workspace's own rollout.manage permission: beta is offered, not taken.
create table tenant_release_settings (
    tenant_id  uuid        primary key references tenants (id) on delete cascade,
    channel    text        not null default 'stable' check (channel in ('stable', 'beta')),
    updated_by text        not null default '',
    updated_at timestamptz not null default now()
);

alter table tenant_release_settings enable row level security;
alter table tenant_release_settings force row level security;
create policy tenant_isolation on tenant_release_settings
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on tenant_release_settings to dlp_app, dlp_system;
