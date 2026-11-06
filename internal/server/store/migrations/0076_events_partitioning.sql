-- Monthly range partitioning of events on occurred_at.
--
-- # Why
--
-- events is the one table that grows with activity rather than with the size of
-- the fleet, and retention (0017) removes it a few thousand rows at a time with
-- `delete ... where occurred_at < cutoff`. At a year of a bank's endpoint
-- traffic that is a WAL and autovacuum bill paid forever. A monthly partition
-- turns "everything older than the longest retention window" into DROP TABLE.
-- ADR-0007 deferred moving events out of Postgres; this keeps them in Postgres
-- and makes the expiry cheap, which is what the log-lake tier (FEAT-003) builds
-- on.
--
-- # Why zero-copy
--
-- The existing table is renamed to events_legacy and ATTACHED as the oldest
-- partition (minvalue up to a month boundary). No row is copied or rewritten, so
-- upgrading a database with tens of millions of events takes the time of one
-- scan, not the time of an INSERT ... SELECT plus a second copy of the data on
-- disk. The price is that rows older than the boundary live in events_legacy
-- until retention drops it as a whole (FEAT-003 does that once every tenant's
-- window has passed its upper bound).
--
-- The attach scans events_legacy once under ACCESS EXCLUSIVE to validate the
-- bound, and building the two new unique indexes (below) scans it again. That
-- is the same trade 0018 made when it re-declared foreign keys: acceptable
-- inside a maintenance window, and bounded by the table size, not by anything
-- the application does. No temporary CHECK constraint is added to skip the
-- attach scan: validating that constraint is itself a full scan, so it would
-- move the cost rather than remove it.
--
-- # Why there is no DEFAULT partition
--
-- A default partition would swallow rows for months that have no partition yet,
-- hiding a stalled maintenance worker until the default is large enough that
-- carving a month out of it needs a long exclusive lock. An insert with no
-- partition fails loudly instead; ingest already rejects timestamps beyond
-- MaxClockSkew in the future, so a worker that keeps three months ahead (see
-- events_ensure_partitions) cannot be outrun by legitimate traffic.
--
-- # The dedupe-key change partitioning forces
--
-- A unique index on a partitioned table must contain the partition key. The old
-- (tenant_id, event_id) uniqueness therefore becomes
-- (tenant_id, event_id, occurred_at), and the primary key (id) becomes
-- (id, occurred_at). Re-sending an event is still stored once because the agent
-- resends the spooled event unchanged, occurred_at included; IngestEvent's
-- ON CONFLICT target is changed to match in the same release. What is given up
-- is rejecting the same event_id arriving with a *different* occurred_at, which
-- no well-behaved agent produces.
--
-- The old single-column constraints are dropped from events_legacy rather than
-- kept as local extras: left in place they would reject an event_id that the
-- rest of the table accepts, depending only on which month it fell in.
--
-- # Row-level security
--
-- The parent AND every partition are FORCE ROW LEVEL SECURITY with a
-- tenant_isolation policy. Queries through the parent are governed by the
-- parent's policy alone, but a partition is also a table a role could name
-- directly, and a table with a tenant_id and no policy is exactly what
-- TestEveryTenantScopedTableForcesRLS exists to catch.
--
-- # Why the runtime roles stay DDL-free
--
-- dlp_app and dlp_system do not own the schema (bootstrap.sql), so they cannot
-- create or drop tables. Partition lifecycle goes through two SECURITY DEFINER
-- functions owned by the migration role: events_ensure_partitions creates
-- upcoming months, events_drop_partition drops one named events partition and
-- refuses anything else. Only dlp_system may execute them.

-- (1) The old table steps aside. -----------------------------------------------

alter table events rename to events_legacy;

-- Constraint-backed indexes cannot be attached under the new key, so they go.
-- Nothing references events(id): the grep over migrations and Go found no
-- foreign key into this table.
alter table events_legacy
    drop constraint events_pkey,
    drop constraint events_tenant_id_event_id_key;

-- (2) The partitioned parent. --------------------------------------------------

create table events (like events_legacy including defaults including constraints)
    partition by range (occurred_at);

alter table events add constraint events_pkey primary key (id, occurred_at);
alter table events add constraint events_tenant_id_event_id_occurred_at_key
    unique (tenant_id, event_id, occurred_at);

alter table events
    add constraint events_tenant_id_fkey
        foreign key (tenant_id) references tenants (id) on delete cascade,
    add constraint events_tenant_id_device_id_fkey
        foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade,
    -- The column list is 0018's fix: without it the parent delete tries to null
    -- tenant_id as well and fails on its NOT NULL.
    add constraint events_tenant_id_incident_id_fkey
        foreign key (tenant_id, incident_id) references incidents (tenant_id, id)
        on delete set null (incident_id);

-- (3) Every remaining index moves to the parent. -------------------------------
--
-- Each legacy index keeps its definition (partial predicates included) on the
-- parent under its original name; the legacy copy is renamed first so the names
-- are free. Attaching events_legacy then matches each legacy index to its
-- parent counterpart instead of building a new one.
do $$
declare
    r record;
begin
    for r in
        select i.indexrelid, c.relname as idx, pg_get_indexdef(i.indexrelid) as def
        from pg_index i
        join pg_class c on c.oid = i.indexrelid
        where i.indrelid = 'public.events_legacy'::regclass
          and not exists (select 1 from pg_constraint k where k.conindid = i.indexrelid)
        order by c.relname
    loop
        execute format('alter index public.%I rename to %I', r.idx, r.idx || '_legacy');
        execute regexp_replace(r.def, ' ON (public\.)?events_legacy ', ' ON public.events ');
    end loop;
end
$$;

-- (4) Attach the old table as the oldest partition. ----------------------------
--
-- The boundary is the start of the month after the newest row (or after now(),
-- whichever is later, so future-dated rows are covered and the current month is
-- always inside the legacy range).
--
-- Reading the newest row needs RLS off for this table, for this transaction
-- only. See 0021 for the whole argument: the migration role binds no tenant, so
-- under FORCE ROW LEVEL SECURITY max() would see zero rows and the boundary would
-- fall at next month regardless of the data, so any row beyond it would make the
-- attach fail. ALTER TABLE is transactional, so a failure rolls the disable back.
alter table events_legacy disable row level security;

do $$
declare
    newest   timestamptz;
    boundary timestamp;
begin
    select max(occurred_at) into newest from events_legacy;
    -- UTC month arithmetic on a plain timestamp so the result does not depend on
    -- the migrating session's TimeZone.
    boundary := date_trunc('month', greatest(newest, now()) at time zone 'utc') + interval '1 month';

    execute format(
        'alter table events attach partition events_legacy for values from (minvalue) to (%L)',
        to_char(boundary, 'YYYY-MM-DD HH24:MI:SS') || '+00');
end
$$;

alter table events_legacy enable row level security;

-- (5) Row-level security on parent and legacy. ---------------------------------

alter table events enable row level security;
alter table events force row level security;
create policy tenant_isolation on events
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

-- events_legacy kept the policy it had as the old events table.
alter table events_legacy force row level security;

-- (6) Privileges, as 0005/0014/0038 left them. ---------------------------------
--
-- Column grants are recorded on the table they were made on, so the new parent
-- starts from nothing and is given the cumulative result: events are immutable
-- except for the columns correlation, explainability and DSAR erasure write.
grant select, insert, update, delete on events to dlp_app, dlp_system;
revoke update, delete on events from dlp_app;
grant update (incident_id, risk_score, risk_factors, actor_user) on events to dlp_app;

-- (7) Create upcoming partitions. ----------------------------------------------
--
-- Starts from the highest existing upper bound (not from the current month), so
-- a worker that was down for a while fills the gap instead of leaving months
-- that would reject late events. Idempotent: existing partitions are skipped and
-- the return value is how many were created.
create function events_ensure_partitions(months_ahead int) returns int
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    this_month timestamp := date_trunc('month', now() at time zone 'utc');
    highest    timestamp;
    p          timestamp;
    last_start timestamp;
    pname      text;
    made       int := 0;
begin
    if months_ahead is null or months_ahead < 0 or months_ahead > 24 then
        raise exception 'events_ensure_partitions: months_ahead must be between 0 and 24, got %', months_ahead;
    end if;

    select max(substring(pg_get_expr(c.relpartbound, c.oid) from 'TO \(''([^'']+)''\)')::timestamptz)
             at time zone 'utc'
      into highest
      from pg_inherits i
      join pg_class c on c.oid = i.inhrelid
     where i.inhparent = 'public.events'::regclass;

    p := coalesce(highest, this_month);
    last_start := this_month + months_ahead * interval '1 month';

    while p <= last_start loop
        pname := 'events_p' || to_char(p, 'YYYYMM');

        if to_regclass(format('public.%I', pname)) is null then
            execute format(
                'create table public.%I partition of public.events for values from (%L) to (%L)',
                pname,
                to_char(p, 'YYYY-MM-DD HH24:MI:SS') || '+00',
                to_char(p + interval '1 month', 'YYYY-MM-DD HH24:MI:SS') || '+00');
            execute format('alter table public.%I enable row level security', pname);
            execute format('alter table public.%I force row level security', pname);
            made := made + 1;
        end if;

        if not exists (select 1 from pg_policies
                        where schemaname = 'public' and tablename = pname
                          and policyname = 'tenant_isolation') then
            execute format(
                'create policy tenant_isolation on public.%I
                     using (tenant_id = app_current_tenant())
                     with check (tenant_id = app_current_tenant())', pname);
        end if;

        p := p + interval '1 month';
    end loop;

    return made;
end
$$;

-- (8) Drop one events partition, and nothing else. -----------------------------
create function events_drop_partition(part text) returns void
language plpgsql
security definer
set search_path = public, pg_temp
as $$
begin
    if part is null or part !~ '^events_(p[0-9]{6}|legacy)$' then
        raise exception 'events_drop_partition: % is not an events partition name', part;
    end if;

    if not exists (select 1
                     from pg_inherits i
                     join pg_class c on c.oid = i.inhrelid
                    where i.inhparent = 'public.events'::regclass
                      and c.relnamespace = 'public'::regnamespace
                      and c.relname = part) then
        raise exception 'events_drop_partition: % is not a partition of events', part;
    end if;

    -- Dropping takes ACCESS EXCLUSIVE on the partition (and a lock on the
    -- parent). Give up rather than queue behind a long query and, in turn, block
    -- every ingest transaction behind this request.
    perform set_config('lock_timeout', '5s', true);

    execute format('drop table public.%I', part);
end
$$;

-- (9) Only the system role may call either. ------------------------------------
revoke all on function events_ensure_partitions(int) from public;
revoke all on function events_drop_partition(text) from public;
grant execute on function events_ensure_partitions(int) to dlp_system;
grant execute on function events_drop_partition(text) to dlp_system;

-- (10) Partitions for the three months after the legacy boundary. -----------------------
select events_ensure_partitions(3);
