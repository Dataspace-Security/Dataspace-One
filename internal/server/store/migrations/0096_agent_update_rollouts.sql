-- Agent self-update, rolled out through the same rings as policy.
--
-- A new agent binary is a bigger change to an endpoint than a new policy
-- bundle: a bad one stops protection and telemetry together, and the device
-- that took it may never check in again to say so. So it travels the way a
-- bundle does -- pilot, canary, early, broad, general -- soaking in each ring,
-- and the promoter halts it when the devices that took it start crashing,
-- failing to update, or going quiet.
--
-- One row per start or rollback. A device is offered the version of the
-- newest row whose ring has reached the device's ring, ignoring rows that
-- were rolled back; that is how a halted rollout keeps the rings it reached
-- and how a newer start that has only reached the pilot ring leaves everyone
-- else where they were. A rollback is a row of its own, complete at every
-- ring from the moment it is made: restoring the version the fleet ran before
-- is the safe direction, and waiting a soak per ring to undo a bad binary
-- would leave it on the machines it is breaking.
create table agent_update_rollouts (
    id               uuid primary key,
    tenant_id        uuid not null references tenants (id) on delete cascade,
    version          text not null
        constraint agent_update_rollouts_version_length check (char_length(version) between 1 and 64),
    -- The version the general ring was on when this one started: what a
    -- rollback restores. Null when nothing was known.
    previous_version text
        constraint agent_update_rollouts_previous_length check (char_length(previous_version) <= 64),
    rollback         boolean not null default false,
    ring             smallint not null default 0
        constraint agent_update_rollouts_ring_check check (ring between 0 and 4),
    status           text not null default 'rolling'
        constraint agent_update_rollouts_status_check
            check (status in ('rolling', 'complete', 'halted', 'rolled_back', 'superseded')),
    speed            text not null default 'standard'
        constraint agent_update_rollouts_speed_check check (speed in ('standard', 'cautious', 'emergency')),
    auto_promote     boolean not null default true,
    soak_seconds     integer
        constraint agent_update_rollouts_soak_check check (soak_seconds is null or soak_seconds >= 0),
    -- File name -> SHA-256 of every platform's binary, as signed.
    files            jsonb not null default '{}'::jsonb,
    -- The signed descriptor (protocol.AgentUpdateDescriptor) and its Ed25519
    -- signature under the tenant's bundle signing key, handed to devices as is.
    descriptor       bytea not null,
    signature        bytea not null,
    halt_reason      text
        constraint agent_update_rollouts_halt_reason_length check (char_length(halt_reason) <= 1000),
    started_by       uuid,
    started_at       timestamptz not null default now(),
    ring_entered_at  timestamptz not null default now(),
    completed_at     timestamptz
);

-- At most one update moves at a time per tenant; a new start supersedes it.
create unique index agent_update_rollouts_one_rolling
    on agent_update_rollouts (tenant_id) where status = 'rolling';
create index agent_update_rollouts_tenant_started_idx
    on agent_update_rollouts (tenant_id, started_at desc);

alter table agent_update_rollouts enable row level security;
alter table agent_update_rollouts force row level security;

create policy tenant_isolation on agent_update_rollouts
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on agent_update_rollouts to dlp_app, dlp_system;

-- What each device says about its own update, from the heartbeat. Kept
-- beside agent_version (which the heartbeat now refreshes too; before this
-- it was written at enrolment and never again).
alter table devices
    add column agent_update_state  text
        constraint devices_agent_update_state_check
            check (agent_update_state in ('downloading', 'restarting', 'confirming',
                                          'updated', 'failed', 'refused')),
    add column agent_update_target text
        constraint devices_agent_update_target_length check (char_length(agent_update_target) <= 64),
    add column agent_update_detail text
        constraint devices_agent_update_detail_length check (char_length(agent_update_detail) <= 500),
    add column agent_update_at     timestamptz;
