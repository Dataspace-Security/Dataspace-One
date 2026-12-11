-- 0634: automatic agent updates.
--
-- tenant_agent_auto_update: the workspace's "Automatic agent updates"
-- setting. When it is on and the server has an agent release newer than the
-- fleet's that no update has started with, the agent update service starts
-- one by itself (internal/server/agentupdate/auto.go): the pilot ring first,
-- widened ring by ring on the usual soak and health gates, inside the
-- promotion window, halting itself when devices fail. A workspace with no row
-- has it on, so a new workspace updates on its own; every workspace that
-- exists now gets a row saying off, so nothing changes for it until someone
-- turns it on.
create table tenant_agent_auto_update (
    tenant_id  uuid        primary key references tenants (id) on delete cascade,
    enabled    boolean     not null,
    updated_by text        not null default '',
    updated_at timestamptz not null default now()
);

-- Before this table's own row security is on. tenants is under FORCE ROW
-- LEVEL SECURITY and migrations bind no tenant, so a plain read of it would
-- see nothing (as 0127 explains); its row security is off only inside this
-- transaction.
alter table tenants disable row level security;
insert into tenant_agent_auto_update (tenant_id, enabled, updated_by)
select id, false, 'migration 0634: existing workspace keeps manual starts' from tenants;
alter table tenants enable row level security;

alter table tenant_agent_auto_update enable row level security;
alter table tenant_agent_auto_update force row level security;
create policy tenant_isolation on tenant_agent_auto_update
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on tenant_agent_auto_update to dlp_app, dlp_system;

-- Per device: follow the workspace (its ring is offered what reaches it),
-- auto (takes the newest release as soon as the server has it, whatever its
-- ring and the workspace setting, unless that version was halted or rolled
-- back), or hold (offered nothing by its ring; stays where it is until
-- someone updates it by hand from the device page).
alter table devices
    add column agent_update_mode text not null default 'follow'
        constraint devices_agent_update_mode_check check (agent_update_mode in ('follow', 'auto', 'hold'));

-- An update offered to one device: "Update now" on the device page, or an
-- 'auto' device taking a release before any rollout has. Signed like a
-- rollout's offer, with the next number of the tenant's update sequence, so
-- the device orders it against every rollout and rollback; the check-in
-- offers whichever of this and the ring's offer is numbered higher. One per
-- device: a newer one replaces it.
create table device_agent_update_offers (
    tenant_id  uuid        not null references tenants (id) on delete cascade,
    device_id  uuid        not null references devices (id) on delete cascade,
    version    text        not null
        constraint device_agent_update_offers_version_length check (char_length(version) between 1 and 64),
    seq        bigint      not null,
    files      jsonb       not null default '{}'::jsonb,
    descriptor bytea       not null,
    signature  bytea       not null,
    reason     text        not null
        constraint device_agent_update_offers_reason_check check (reason in ('now', 'auto')),
    created_by uuid,
    created_at timestamptz not null default now(),
    primary key (tenant_id, device_id)
);

alter table device_agent_update_offers enable row level security;
alter table device_agent_update_offers force row level security;
create policy tenant_isolation on device_agent_update_offers
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on device_agent_update_offers to dlp_app, dlp_system;
