-- 0181: one row per rollout move, and how long each device has run its
-- bundle (gaps GA27, GA28).
--
-- # rollout_moves
--
-- The rollout history used to be one row per rollout plus whatever the audit
-- log happened to hold. Promotions the promoter made on its own were never
-- audited, and no move said how many devices it reached. A history that can
-- only show the moves a person made is not a history of the rollout.
--
-- A trigger rather than application code, for the same reason 0078 used one
-- for updated_at: it covers every writer -- a publish, a rollback, a promote
-- by hand or by the promoter on any replica, a skipped empty ring, a hold, a
-- halt, completion -- including writers added later. What it records:
--
--   publish / rollback / restore  a new rollout row starting at the pilot
--                                 ring; the actor and note come from the
--                                 bundle that was signed (compiled_by, note).
--                                 A rollback is the insert made in the same
--                                 transaction that closed another rollout as
--                                 rolled_back.
--   promote                       the ring went up.
--   complete                      the last ring passed its gate.
--   hold / halt                   the impact gate held it, or it was halted
--                                 (by a person or by the health check).
--
-- Rows a bundle refresh carries forward (store.RecordOverrideRefresh: a
-- complete row, or a rolling row re-signed with the same ring and clock) are
-- not moves -- nothing new reached a device's ring -- and are skipped: a
-- carried row starts with a started_at before its own transaction.
-- Superseding is not recorded as a move either; the superseded rollout's
-- status already says it, and the publish that superseded it is the move.
--
-- The actor of a promote, hold or halt is the signed-in person whose request
-- made it, bound for the transaction as app.actor_id / app.actor_email by
-- store.DB.InTenant. Empty means nobody: the promoter or the health check
-- did it on its own, and the console says so ("Gate 1").
--
-- devices is how many devices of the rollout's scope sit in the ring the move
-- concerns at that moment -- the devices the move offered the bundle to.
--
-- # devices.bundle_version_since
--
-- When a device started reporting the bundle version it runs now, set by a
-- trigger whenever bundle_version changes, so "v3 · 18 h" is a fact about
-- the device rather than a guess. Null for a device that has not changed
-- version since this column existed; the console then says nothing rather
-- than inventing a time.

create table if not exists rollout_moves (
    id             uuid        primary key default gen_random_uuid(),
    tenant_id      uuid        not null references tenants (id) on delete cascade,
    rollout_id     uuid        not null,
    bundle_version bigint      not null,
    kind           text        not null
        constraint rollout_moves_kind_check
        check (kind in ('publish', 'rollback', 'restore', 'promote', 'complete', 'hold', 'halt')),
    from_ring      smallint,
    to_ring        smallint    not null,
    devices        integer     not null default 0,
    actor_id       uuid,
    actor_email    text        not null default '',
    note           text        not null default '',
    -- For a rollback, the version that was rolled back.
    rolled_back_version bigint,
    at             timestamptz not null default now(),

    foreign key (tenant_id, rollout_id) references policy_rollouts (tenant_id, id) on delete cascade
);

create index if not exists rollout_moves_tenant_at_idx on rollout_moves (tenant_id, at desc);
create index if not exists rollout_moves_rollout_idx on rollout_moves (tenant_id, rollout_id);

alter table rollout_moves enable row level security;
alter table rollout_moves force row level security;

do $$
begin
    if not exists (
        select 1 from pg_policies
        where tablename = 'rollout_moves' and policyname = 'tenant_isolation') then
        create policy tenant_isolation on rollout_moves
            using (tenant_id = app_current_tenant())
            with check (tenant_id = app_current_tenant());
    end if;
end $$;

-- Written only by the trigger; history is not edited.
grant select, insert on rollout_moves to dlp_app, dlp_system;

-- How many devices of a rollout's scope sit in one ring. The same population
-- store.InRolloutScope defines for the health gate.
create or replace function rollout_scope_ring_devices(p_tenant uuid, p_group uuid, p_ring smallint)
returns integer
language sql
stable
set search_path = public
as $$
    select count(*)::integer
    from devices d
    where d.tenant_id = p_tenant
      and d.rollout_ring = p_ring
      and d.quarantined_at is null and d.retired_at is null
      and (case when p_group is null
                then d.device_group_id is null
                     or not exists (select 1 from policy_bundles scope_b
                                    where scope_b.tenant_id = p_tenant
                                      and scope_b.device_group_id = d.device_group_id)
                else d.device_group_id = p_group end)
$$;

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
        v_note := '';
    elsif new.status = 'complete' and old.status = 'rolling' then
        v_kind := 'complete';
        v_note := '';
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

drop trigger if exists rollout_record_move on policy_rollouts;
create trigger rollout_record_move
    after insert or update on policy_rollouts
    for each row execute function rollout_record_move();

grant execute on function rollout_scope_ring_devices(uuid, uuid, smallint) to dlp_app, dlp_system;
grant execute on function rollout_record_move() to dlp_app, dlp_system;

-- devices.bundle_version_since

do $$
begin
    if not exists (
        select 1 from information_schema.columns
        where table_name = 'devices' and column_name = 'bundle_version_since') then
        alter table devices add column bundle_version_since timestamptz;
    end if;
end $$;

create or replace function devices_bundle_version_since() returns trigger
language plpgsql
as $$
begin
    new.bundle_version_since := now();
    return new;
end
$$;

-- Fires only when the version actually changes, so the heartbeat path pays
-- nothing for the ordinary heartbeat that reports the same version again.
drop trigger if exists devices_bundle_version_since on devices;
create trigger devices_bundle_version_since
    before update of bundle_version on devices
    for each row
    when (old.bundle_version is distinct from new.bundle_version)
    execute function devices_bundle_version_since();
