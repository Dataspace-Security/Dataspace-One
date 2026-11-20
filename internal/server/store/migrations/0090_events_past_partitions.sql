-- Partitions for events that arrive late.
--
-- events is partitioned by month and has no default partition (0076), so an
-- insert dated in a month with no partition fails. events_ensure_partitions only
-- ever creates months going FORWARD, and retention drops empty partitions as they
-- age, so the months behind us exist only by accident of when the database was
-- made. That was harmless while ingest refused events older than 30 days.
--
-- It stopped being harmless when the agent's offline queue met a laptop that was
-- dark for six weeks: its oldest events were refused and, because the agent drops
-- what the server refuses, lost. Ingest now accepts events up to MaxEventAge old
-- (400 days, the default event retention), and this function keeps a partition in
-- place for every month in that window, so a late event has somewhere to land.
--
-- Months already covered by events_legacy (which runs from MINVALUE to its
-- boundary) are skipped without trying, because CREATE ... PARTITION OF takes an
-- exclusive lock on events and a pass that tried and failed every hour would
-- stall ingest every hour. Idempotent: existing partitions are skipped, and the
-- return value is how many were created.
--
-- Creating a partition takes that exclusive lock on events even when it is
-- granted at once, and WAITING for it queues every ingest transaction behind
-- the waiter. So the lock is given five seconds, as events_drop_partition does:
-- a month that could not be locked is left for the next pass, which is an hour
-- away and finds the table quiet far more often than not.
--
-- The creation itself is one helper, shared with events_ensure_partitions below
-- instead of written out a second time with the row-level-security steps that
-- must not drift apart.
create function events_create_month_partition(month_start timestamp) returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    pname text := 'events_p' || to_char(month_start, 'YYYYMM');
begin
    if to_regclass(format('public.%I', pname)) is not null then
        return false;
    end if;

    perform set_config('lock_timeout', '5s', true);
    begin
        execute format(
            'create table public.%I partition of public.events for values from (%L) to (%L)',
            pname,
            to_char(month_start, 'YYYY-MM-DD HH24:MI:SS') || '+00',
            to_char(month_start + interval '1 month', 'YYYY-MM-DD HH24:MI:SS') || '+00');
        execute format('alter table public.%I enable row level security', pname);
        execute format('alter table public.%I force row level security', pname);
        execute format(
            'create policy tenant_isolation on public.%I
                 using (tenant_id = app_current_tenant())
                 with check (tenant_id = app_current_tenant())', pname);
        return true;
    exception
        when invalid_object_definition then
            -- Another partition already covers this month.
            return false;
        when lock_not_available then
            -- Ingest was busy; the next pass will find the table quieter.
            return false;
    end;
end
$$;

-- Internal: reached only through the two functions below, which run as the
-- migration role. Not granted to dlp_system, which could otherwise create
-- partitions of its own choosing.
revoke all on function events_create_month_partition(timestamp) from public;

create function events_ensure_past_partitions(months_behind int) returns int
language plpgsql
security definer
set search_path = public, pg_temp
as $$
declare
    this_month timestamp := date_trunc('month', now() at time zone 'utc');
    legacy_to  timestamp;
    p          timestamp;
    made       int := 0;
begin
    if months_behind is null or months_behind < 0 or months_behind > 120 then
        raise exception 'events_ensure_past_partitions: months_behind must be between 0 and 120, got %', months_behind;
    end if;

    -- Where the MINVALUE partition ends, if there is one.
    select (substring(pg_get_expr(c.relpartbound, c.oid) from 'TO \(''([^'']+)''\)')::timestamptz)
             at time zone 'utc'
      into legacy_to
      from pg_inherits i
      join pg_class c on c.oid = i.inhrelid
     where i.inhparent = 'public.events'::regclass
       and pg_get_expr(c.relpartbound, c.oid) like 'FOR VALUES FROM (MINVALUE)%';

    p := this_month - months_behind * interval '1 month';

    while p < this_month loop
        if (legacy_to is null or p + interval '1 month' > legacy_to)
           and events_create_month_partition(p) then
            made := made + 1;
        end if;
        p := p + interval '1 month';
    end loop;

    return made;
end
$$;

revoke all on function events_ensure_past_partitions(int) from public;
grant execute on function events_ensure_past_partitions(int) to dlp_system;

-- The forward function from 0076 creates its partitions the same way, so it
-- uses the helper too: one place that knows what a partition of events needs.
-- It keeps its own check that every partition has the isolation policy, which
-- also covers partitions that predate the helper.
create or replace function events_ensure_partitions(months_ahead int) returns int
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

        if events_create_month_partition(p) then
            made := made + 1;
        end if;

        if to_regclass(format('public.%I', pname)) is not null
           and not exists (select 1 from pg_policies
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
