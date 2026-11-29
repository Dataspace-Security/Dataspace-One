-- 0278: the reason a person gives for promoting a rollout is recorded on the
-- rollout history's promote row, not only on the audit row (round-5 fleet
-- follow-up to FL-5).
--
-- The promote handlers bind it for their transaction as app.move_note
-- (store.WithMoveNote, set beside app.actor_id by store.DB.InTenant); the
-- trigger 0181 created reads it for a promote, and for the completion a
-- promote by hand reaches at the last ring. Every other writer -- the
-- promoter on its own, a publish, a hold, a halt -- binds nothing, so their
-- rows are unchanged: a promote with no reason keeps an empty note, as before.
--
-- Only the function body changes; the trigger, the table and its grants are
-- 0181's. The function is replaced whole so it reads as one definition.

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
