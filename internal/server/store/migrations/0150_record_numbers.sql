-- 0150: human-readable record numbers, INC-1043 and REQ-0412 (GA16).
--
-- Incidents and approval requests are identified by UUIDv7s. Correct, and
-- useless out loud: nobody reads "0193a4f2-..." down a phone line or types it
-- into a ticket. The console showed the first eight characters, which is
-- neither memorable nor guaranteed unique. A per-tenant number is both.
--
-- # Why a counter table and not a sequence
--
-- A Postgres sequence is global, so tenant B's numbers would reveal how many
-- incidents tenant A had (and how fast). One counter row per (tenant, kind),
-- incremented with an upsert, keeps each tenant's numbers its own and dense,
-- and the row lock it takes serialises two concurrent inserts in one tenant
-- without touching any other tenant.
--
-- # Why AFTER INSERT, not BEFORE
--
-- Incidents are opened by an `insert ... on conflict do update` (the
-- correlation upsert in store.correlateIncident): every event of a burst
-- *tries* to insert and most of them update instead. A BEFORE INSERT trigger
-- fires for every attempt, so it would burn a number per event. An AFTER
-- INSERT row trigger fires only when a row was really inserted -- the update
-- path fires AFTER UPDATE triggers instead -- so a burst of 400 events takes
-- exactly one number. Approval requests use the same upsert shape for retries.
--
-- Numbers are never reused: a purged incident keeps its number spent, so an
-- old ticket saying INC-1043 can never come to mean a different incident.

create table if not exists record_numbers (
    tenant_id uuid   not null references tenants (id) on delete cascade,
    kind      text   not null
        constraint record_numbers_kind_check check (kind in ('incident', 'approval_request')),
    last      bigint not null default 0,
    primary key (tenant_id, kind)
);

alter table record_numbers enable row level security;
alter table record_numbers force row level security;

create policy tenant_isolation on record_numbers
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update on record_numbers to dlp_app, dlp_system;

alter table incidents add column if not exists number bigint;
alter table approval_requests add column if not exists number bigint;

-- Backfill: existing records numbered in the order they were opened, from 1.
-- Migrations run as dlp_migrate, which binds no tenant, so under FORCE RLS
-- these statements would match nothing (see 0021). RLS is switched off for
-- this transaction only; ALTER TABLE is transactional, so a failure rolls the
-- disable back with everything else.
alter table incidents disable row level security;
alter table approval_requests disable row level security;
alter table record_numbers disable row level security;

update incidents i
set number = n.rn
from (
    select id, row_number() over (partition by tenant_id order by first_seen, id) as rn
    from incidents
) n
where n.id = i.id and i.number is null;

update approval_requests a
set number = n.rn
from (
    select id, row_number() over (partition by tenant_id order by requested_at, id) as rn
    from approval_requests
) n
where n.id = a.id and a.number is null;

insert into record_numbers (tenant_id, kind, last)
select tenant_id, 'incident', max(number) from incidents group by tenant_id
on conflict (tenant_id, kind) do update set last = greatest(record_numbers.last, excluded.last);

insert into record_numbers (tenant_id, kind, last)
select tenant_id, 'approval_request', max(number) from approval_requests group by tenant_id
on conflict (tenant_id, kind) do update set last = greatest(record_numbers.last, excluded.last);

alter table incidents enable row level security;
alter table approval_requests enable row level security;
alter table record_numbers enable row level security;

create unique index if not exists incidents_tenant_number_idx
    on incidents (tenant_id, number);
create unique index if not exists approval_requests_tenant_number_idx
    on approval_requests (tenant_id, number);

-- The trigger runs as whoever inserted the row: inside store.InTenant the
-- tenant is bound, so the counter row RLS admits is exactly new.tenant_id's;
-- the system role bypasses RLS. Empty search_path, like app_current_tenant,
-- so a caller-controlled search_path cannot shadow the tables it names.
create or replace function assign_record_number() returns trigger
    language plpgsql
    set search_path = ''
as $$
declare
    next_number bigint;
begin
    insert into public.record_numbers as rn (tenant_id, kind, last)
    values (new.tenant_id, tg_argv[0], 1)
    on conflict (tenant_id, kind) do update set last = rn.last + 1
    returning rn.last into next_number;

    if tg_argv[0] = 'incident' then
        update public.incidents set number = next_number where id = new.id;
    else
        update public.approval_requests set number = next_number where id = new.id;
    end if;
    return null;
end
$$;

grant execute on function assign_record_number() to dlp_app, dlp_system;

drop trigger if exists incidents_assign_number on incidents;
create trigger incidents_assign_number
    after insert on incidents
    for each row execute function assign_record_number('incident');

drop trigger if exists approval_requests_assign_number on approval_requests;
create trigger approval_requests_assign_number
    after insert on approval_requests
    for each row execute function assign_record_number('approval_request');
