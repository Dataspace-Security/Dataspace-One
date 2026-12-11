-- 0642: an agent update can be paused and resumed, as a policy rollout can
-- (0279). V2 release model, plan item 9: the same pause rules for every
-- release type. Halt stays the one-way emergency stop; a pause is the
-- temporary one.
--
-- A paused update stops widening: the promoter reads only rolling rows
-- (store.AgentUpdateRolloutsToPromote), a promote by hand is refused until it
-- is resumed, and the rings it reached keep being offered its version, so no
-- device is moved by a pause. Resume puts it back to rolling at the same ring.
-- Halt and roll back still work from paused; a newer start supersedes it as it
-- would a rolling one.
--
-- The soak does not count paused time. paused_at is when the current pause
-- began; paused_seconds is the paused time already spent in the current ring,
-- added to on resume and cleared when the update enters a new ring.
-- ring_entered_at itself is left alone, so the console still says truthfully
-- when the ring was entered.
alter table agent_update_rollouts drop constraint if exists agent_update_rollouts_status_check;
alter table agent_update_rollouts
    add constraint agent_update_rollouts_status_check
        check (status in ('rolling', 'paused', 'complete', 'halted', 'rolled_back', 'superseded'));
alter table agent_update_rollouts add column if not exists paused_at timestamptz;
alter table agent_update_rollouts add column if not exists pause_reason text;
alter table agent_update_rollouts add column if not exists paused_seconds integer not null default 0;
alter table agent_update_rollouts drop constraint if exists agent_update_rollouts_pause_reason_length;
alter table agent_update_rollouts
    add constraint agent_update_rollouts_pause_reason_length check (char_length(pause_reason) <= 1000);
alter table agent_update_rollouts drop constraint if exists agent_update_rollouts_paused_seconds_check;
alter table agent_update_rollouts
    add constraint agent_update_rollouts_paused_seconds_check check (paused_seconds >= 0);
