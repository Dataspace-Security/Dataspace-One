-- 0214: retention extras (gaps-p8, GC10): a scoped legal hold, the deletion
-- log, and the record of data-subject requests.
--
-- 1. legal_holds gains a scope. 'workspace' (the default, and what every
--    existing hold is) freezes deletion of everything, exactly as before.
--    'scoped' freezes it only for the named people (by the address their
--    events and incidents are recorded under, lower-cased) and devices.
--    Still one hold per tenant: a scoped hold is one hold with a list, so
--    "release the hold" stays one act. The retention purges, the partition
--    drop and DSAR erasure read the scope (store/retention.go, "What no purge
--    may take"); a hold of either scope keeps the log lake whole, because
--    the lake's objects are not per person.
--
-- 2. retention_runs is the deletion log: per tenant, per sweep pass, how many
--    rows of each kind were deleted. Counts only -- never what was deleted.
--    A pass that deleted nothing is recorded too, so "when did the sweep
--    last run" has an answer; the console shows the passes that deleted
--    something by default.
--
-- 3. dsar_requests records every data-subject request an administrator ran:
--    a lookup/export, a ZIP export, an erasure, with its outcome. The person
--    is named in `subject` so an administrator can see whose data was asked
--    for -- the same address the audit log's dsar.export entry already
--    carries -- and blanked to null by a completed erasure of that person,
--    found by subject_hash (the same tenant-salted hash dsar_erasures uses).

alter table legal_holds
    add column if not exists scope      text   not null default 'workspace',
    add column if not exists people     text[] not null default '{}',
    add column if not exists device_ids uuid[] not null default '{}';

do $$
begin
    if not exists (select 1 from pg_constraint where conname = 'legal_holds_scope_check') then
        alter table legal_holds add constraint legal_holds_scope_check
            check (scope in ('workspace', 'scoped'));
    end if;
    if not exists (select 1 from pg_constraint where conname = 'legal_holds_scoped_names_someone') then
        -- A scoped hold that names nobody would freeze nothing while the
        -- console says "on hold"; refuse it. A workspace hold carries no list.
        alter table legal_holds add constraint legal_holds_scoped_names_someone
            check ((scope = 'workspace' and cardinality(people) = 0 and cardinality(device_ids) = 0)
                or (scope = 'scoped' and cardinality(people) + cardinality(device_ids) between 1 and 500));
    end if;
end$$;

create table if not exists retention_runs (
    id               uuid primary key,
    tenant_id        uuid        not null references tenants (id) on delete cascade,
    ran_at           timestamptz not null default now(),
    events           bigint      not null default 0,
    evidence         bigint      not null default 0,
    incidents        bigint      not null default 0,
    archived_events  bigint      not null default 0,
    employee_reports bigint      not null default 0,
    -- Classes that hit the per-pass cap and continue on the next pass.
    capped           text[]      not null default '{}',
    -- The hold in force during the pass, if any: 'workspace', 'scoped' or ''.
    held             text        not null default ''
);

create index if not exists retention_runs_tenant_idx on retention_runs (tenant_id, ran_at desc);

alter table retention_runs enable row level security;
alter table retention_runs force row level security;

drop policy if exists tenant_isolation on retention_runs;
create policy tenant_isolation on retention_runs
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

-- A log: written by the sweep, read by the console, never edited.
grant select, insert on retention_runs to dlp_app, dlp_system;

create table if not exists dsar_requests (
    id                 uuid primary key,
    tenant_id          uuid        not null references tenants (id) on delete cascade,
    kind               text        not null
        constraint dsar_requests_kind_check check (kind in ('export', 'export_zip', 'erase')),
    subject            text
        constraint dsar_requests_subject_len check (subject is null or char_length(subject) <= 320),
    subject_hash       bytea       not null,
    requested_at       timestamptz not null default now(),
    requested_by       uuid,
    requested_by_email text        not null default '',
    -- exported: the data was assembled and returned; erased: an erasure ran;
    -- withheld: an erasure kept everything because a legal hold covered the
    -- person.
    outcome            text        not null
        constraint dsar_requests_outcome_check check (outcome in ('exported', 'erased', 'withheld')),
    -- Rows found (export) or changed / kept (erase).
    row_count          bigint      not null default 0,

    foreign key (tenant_id, requested_by) references users (tenant_id, id) on delete set null (requested_by)
);

create index if not exists dsar_requests_tenant_idx on dsar_requests (tenant_id, requested_at desc);
create index if not exists dsar_requests_subject_idx on dsar_requests (tenant_id, subject_hash);

alter table dsar_requests enable row level security;
alter table dsar_requests force row level security;

drop policy if exists tenant_isolation on dsar_requests;
create policy tenant_isolation on dsar_requests
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

-- update: a completed erasure blanks `subject` on the person's earlier rows.
grant select, insert, update on dsar_requests to dlp_app, dlp_system;
