-- 0122: an ordered agent-update sequence, and the uninstall tombstone.
--
-- Sequence. Every agent-update start and rollback gets a number from one
-- database sequence, assigned before the descriptor is signed and signed
-- inside it (protocol.AgentUpdateDescriptor.Seq). One sequence for every
-- tenant is still strictly increasing within each, which is all the agent
-- needs: it keeps the highest number it has acted on and refuses an offer at
-- or below it, so a replayed old signed "roll back to vX" cannot move it
-- backwards. Rows signed before this migration keep seq 0 and sort below
-- every numbered one.
create sequence agent_update_seq as bigint minvalue 1;
grant usage, select on sequence agent_update_seq to dlp_app, dlp_system;

alter table agent_update_rollouts
    add column seq bigint not null default 0
        constraint agent_update_rollouts_seq_check check (seq >= 0);

create unique index agent_update_rollouts_tenant_seq
    on agent_update_rollouts (tenant_id, seq) where seq > 0;

-- Tombstone. Set when the agent reports an uninstall done with a valid code
-- (tamper report kind uninstall_authorized), so the console can tell a
-- machine whose agent was removed on purpose from one that went quiet. The
-- server's receipt time, not the device's clock: the heartbeat clears it once
-- the device is heard from more than a few minutes after it, a reinstall that
-- kept the identity, or an uninstall that stopped after the code was checked.
-- Re-enrolment clears it too.
alter table devices
    add column uninstalled_at timestamptz;
