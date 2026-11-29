-- 0279: a policy rollout can be paused and resumed (round-6 decision on
-- fleet finding 25). Halt stays the one-way emergency stop; a pause is the
-- temporary one.
--
-- # The paused status
--
-- A paused rollout stops widening: the promoter neither promotes, holds nor
-- halts it (store.RolloutsReadyToPromote reads only rolling rows), and a
-- promote by hand is refused until it is resumed. Its bundle stays served at
-- every ring it reached (store.servedStatuses), so no device is moved by a
-- pause. Resume puts it back to rolling at the same ring. Halt and roll back
-- still work from paused; a publish to the same scope supersedes it as it
-- would a rolling one.
--
-- # The soak clock
--
-- The soak does not count paused time. paused_at is when the current pause
-- began; paused_seconds is the paused time already spent in the current
-- ring, added to on resume and cleared when the rollout enters a new ring.
-- A ring's soak has run for (now, or paused_at while paused) minus
-- ring_entered_at minus paused_seconds. ring_entered_at itself is left alone,
-- so the console still says truthfully when the ring was entered, and the
-- impact gate still compares every hour devices really ran the bundle.
--
-- # The history
--
-- rollout_moves gains pause and resume rows, written by the same trigger as
-- every other move: the person comes from app.actor_id / app.actor_email and
-- the reason from app.move_note (store.WithMoveNote), as 0278 does for a
-- promote. A halt from paused records a halt, as from rolling.

alter table policy_rollouts drop constraint policy_rollouts_status_check;
alter table policy_rollouts add constraint policy_rollouts_status_check
    check (status in ('rolling', 'paused', 'complete', 'halted', 'rolled_back', 'superseded'));

alter table policy_rollouts add column if not exists paused_at timestamptz;
alter table policy_rollouts add column if not exists pause_reason text;
alter table policy_rollouts add column if not exists paused_seconds integer not null default 0;
alter table policy_rollouts drop constraint if exists policy_rollouts_paused_seconds_check;
alter table policy_rollouts add constraint policy_rollouts_paused_seconds_check
    check (paused_seconds >= 0);
-- A paused row always says since when, or its soak could not be stopped.
alter table policy_rollouts drop constraint if exists policy_rollouts_paused_at_check;
alter table policy_rollouts add constraint policy_rollouts_paused_at_check
    check (status <> 'paused' or paused_at is not null);

alter table rollout_moves drop constraint rollout_moves_kind_check;
alter table rollout_moves add constraint rollout_moves_kind_check
    check (kind in ('publish', 'rollback', 'restore', 'promote', 'complete', 'hold', 'halt',
                    'pause', 'resume'));

-- Only the function body changes; the trigger is 0181's.
create or replace function rollout_record_move() returns trigger
language plpgsql
set search_path = public
as $$
declare
    v_version     bigint;
    v_group       uuid;
    v_author      uuid;
    v_note        text;
    v_restored    bigint;
    v_kind        text;
    v_from        smallint;
    v_to          smallint;
    v_actor_id    uuid;
    v_actor_email text;
    v_rolled_back bigint;
begin
    select b.version, b.device_group_id, b.compiled_by, coalesce(b.note, ''), b.restored_from
      into v_version, v_group, v_author, v_note, v_restored
      from policy_bundles b
     where b.id = new.bundle_id and b.tenant_id = new.tenant_id;

    v_actor_id    := nullif(current_setting('app.actor_id', true), '')::uuid;
    v_actor_email := coalesce(current_setting('app.actor_email', true), '');

    if tg_op = 'INSERT' then
        -- A refresh's carried rows are not moves (see the header).
        if new.status <> 'rolling' or new.started_at < transaction_timestamp() then
            return new;
        end if;
        select o.version into v_rolled_back
          from policy_rollouts r
          join policy_bundles o on o.id = r.bundle_id
         where r.tenant_id = new.tenant_id
           and r.status = 'rolled_back'
           and r.completed_at = transaction_timestamp()
         order by o.version desc
         limit 1;
        if v_rolled_back is not null then
            v_kind := 'rollback';
        elsif v_restored is not null then
            v_kind := 'restore';
        else
            v_kind := 'publish';
        end if;
        -- Whoever signed the bundle is who published it.
        if v_author is not null then
            v_actor_id := v_author;
            select u.email into v_actor_email from users u
             where u.id = v_author and u.tenant_id = new.tenant_id;
            v_actor_email := coalesce(v_actor_email, '');
        end if;
        insert into rollout_moves (tenant_id, rollout_id, bundle_version, kind, from_ring, to_ring,
                                   devices, actor_id, actor_email, note, rolled_back_version)
        values (new.tenant_id, new.id, coalesce(v_version, 0), v_kind, null, new.ring,
                rollout_scope_ring_devices(new.tenant_id, v_group, new.ring),
                v_actor_id, coalesce(v_actor_email, ''), v_note, v_rolled_back);
        return new;
    end if;

    -- UPDATE
    v_from := old.ring;
    v_to   := new.ring;
    if new.ring > old.ring and new.status = 'rolling' then
        v_kind := 'promote';
        v_note := coalesce(current_setting('app.move_note', true), '');
    elsif new.status = 'complete' and old.status = 'rolling' then
        v_kind := 'complete';
        v_note := coalesce(current_setting('app.move_note', true), '');
    elsif new.status = 'halted' and old.status <> 'halted' then
        v_kind := 'halt';
        v_note := coalesce(new.halt_reason, '');
    elsif new.status = 'paused' and old.status = 'rolling' then
        v_kind := 'pause';
        v_note := coalesce(nullif(current_setting('app.move_note', true), ''),
                           new.pause_reason, '');
    elsif new.status = 'rolling' and old.status = 'paused' then
        v_kind := 'resume';
        v_note := coalesce(current_setting('app.move_note', true), '');
    elsif new.held_at is not null and old.held_at is null and new.status = 'rolling' then
        v_kind := 'hold';
        v_note := coalesce(new.held_reason, '');
    else
        return new;
    end if;

    insert into rollout_moves (tenant_id, rollout_id, bundle_version, kind, from_ring, to_ring,
                               devices, actor_id, actor_email, note)
    values (new.tenant_id, new.id, coalesce(v_version, 0), v_kind, v_from, v_to,
            rollout_scope_ring_devices(new.tenant_id, v_group, v_to),
            v_actor_id, coalesce(v_actor_email, ''), left(v_note, 2000));
    return new;
end
$$;

grant execute on function rollout_record_move() to dlp_app, dlp_system;
