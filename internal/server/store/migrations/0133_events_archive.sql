-- events_archive: where a partition drop puts the events it may not take.
--
-- # Why
--
-- A monthly events partition that still holds a protected event -- one of a
-- tenant under a legal hold, or one behind an open incident (0120) -- is
-- refused by the partition drop, and the refusal is the right safety net:
-- dropping the partition would erase records a hold or an investigation
-- requires. The price is that retention then never frees the space for
-- protected-but-aged events: while the hold is in force the partition stays,
-- month after month.
--
-- The archiving drop (store.DropEventPartitionArchiving) turns that refusal
-- into an archive step: it moves exactly the protected rows out of the
-- partition into this table, then drops the now-unprotected partition, in one
-- transaction under the partition-maintenance lock. Nothing is ever erased by
-- the drop that was protected at drop time; what is unprotected is already
-- past its tenant's retention window -- the sweep gates on that before calling
-- -- and a partition drop is how it was always meant to go.
--
-- # Shape: range-partitioned like events, with one DEFAULT partition
--
-- The table mirrors events' columns and is range-partitioned by occurred_at
-- like events, so it keeps the partition shape a future retention sweep over
-- the archive itself can use (drop a partition, not delete a row at a time).
--
-- It gets a single DEFAULT partition (events_archive_default) rather than
-- monthly siblings: the only writer is the archiving drop, and it runs under
-- the same maintenance lock the partition creators do, so no month can be
-- missed by legitimate traffic. 0076's reason for having no default on events
-- -- hiding a stalled maintenance worker in a partition ingest writes to --
-- does not apply here: ingest never writes to the archive, and a move that
-- cannot find a partition for a row must fail rather than quietly hold the
-- drop, which a default partition would hide. The DEFAULT is the backstop
-- that keeps the move (and with it the transaction it is part of) from ever
-- failing on partitioning, not on the data.
--
-- # Columns and constraints
--
-- LIKE copies the column definitions, nullability, defaults, column CHECK
-- constraints and column comments off the partitioned parent. It does not
-- carry the table-level constraints, and a partitioned table's primary key
-- and unique key must include the partition key anyway (0076's
-- partition-aware keys), so they are re-declared on the archive parent:
--
--   - the primary key and the dedupe key include occurred_at, as every key on
--     a partition of events must (0076); the unique key in particular is what
--     makes a second archiving of the same row an error, not a duplicate.
--   - the foreign keys mirror events' exactly: a tenant's cascade delete
--     reaches the archive with its live table, and an incident's deletion
--     nulls the link rather than orphaning the archived event behind it.
--
-- The one index is the read pattern: tenant events, newest first.
--
-- # Row-level security and grants
--
-- The parent and the DEFAULT partition are FORCE ROW LEVEL SECURITY with the
-- tenant_isolation policy, as every partition of events is (0076), so a new
-- table with a tenant_id and no policy is caught by
-- TestEveryTenantScopedTableForcesRLS like every other one.
--
-- dlp_app reads the archive: its rows are the very events the console would
-- otherwise have shown, and a later release wires the read side (the event
-- list, incident detail) to see both tables. dlp_app has no write on the
-- archive, exactly as it has no general write on events (0005/0076): the
-- archive is append-only through the archiving drop and its own future
-- retention, both of which run under dlp_system, which is why dlp_system
-- gets insert and delete here.
create table events_archive (like events including defaults including constraints including comments)
    partition by range (occurred_at);

alter table events_archive
    add constraint events_archive_pkey primary key (id, occurred_at),
    add constraint events_archive_tenant_id_event_id_occurred_at_key
        unique (tenant_id, event_id, occurred_at);

alter table events_archive
    add constraint events_archive_tenant_id_fkey
        foreign key (tenant_id) references tenants (id) on delete cascade,
    add constraint events_archive_tenant_id_device_id_fkey
        foreign key (tenant_id, device_id) references devices (tenant_id, id)
        on delete cascade,
    add constraint events_archive_tenant_id_incident_id_fkey
        foreign key (tenant_id, incident_id) references incidents (tenant_id, id)
        on delete set null (incident_id);

create index events_archive_tenant_time_idx on events_archive (tenant_id, occurred_at desc);

create table events_archive_default partition of events_archive default;

alter table events_archive enable row level security;
alter table events_archive force row level security;
create policy tenant_isolation on events_archive
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

alter table events_archive_default enable row level security;
alter table events_archive_default force row level security;
create policy tenant_isolation on events_archive_default
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select on events_archive to dlp_app;
-- DSAR erasure (store/dsar.go) blanks the archive's identifying columns:
-- the same two narrow column grants as the live table, nothing else. The
-- leaf needs its own: a grant on the partitioned parent does not
-- retro-cover it, as the table grants above show.
grant update (actor_user, unverified_mailbox) on events_archive to dlp_app;
grant select, insert, update, delete on events_archive to dlp_system;

-- Two details the parent's grants do not cover:
--
-- 1. The DEFAULT leaf was created above, before these grants, so it did not
--    inherit them (a grant on a partitioned parent does not retro-cover
--    existing leaves; 0076 is safe only because its partitions attach
--    after the grants). The planner checks the leaf it routes to.
-- 2. The retention purge locks its rows with "for update ... skip locked",
--    and that locking form requires the UPDATE privilege on the locked
--    table -- insert, select and delete are not enough. dlp_system gets the
--    same four as on events itself; there is no row-editing API, so update
--    serves only the purge's lock.
grant select on events_archive_default to dlp_app;
grant update (actor_user, unverified_mailbox) on events_archive_default to dlp_app;
grant select, insert, update, delete on events_archive_default to dlp_system;
