-- 0119: the missing foreign-key indexes, the script library's over-broad
-- grants, and two script foreign keys that cascade where the design says the
-- history must outlive the subject.
--
-- Two reviewers' findings, one migration, because they share the same
-- remedy shape: the objects the schema already promised.
--
-- # 1. Foreign-key indexes
--
-- 0111 and 0113 added composite foreign keys with no index behind them, and
-- Postgres enforces an indexless foreign key by scanning the child table on
-- every parent-row change. The retention sweep deletes incidents in
-- five-thousand-row batches; each delete of one incident sequence-scans
-- every incident ticket, playbook run and file retrieval of the tenant to
-- find what cascades, and the same scan shape repeats for the device and
-- finding keys when a device retires or a finding is deleted. The existing
-- indexes do not cover the keys:
--
--   incident_tickets_once_idx        partial, destination_id not null;
--   incident_tickets_sync_idx        leads with destination_id;
--   playbook_runs_recent_idx         leads with started_at;
--   file_retrievals_incident_idx     leads with incident_id, not the
--                                    composite key (tenant_id, device_id);
--   cleanup_tasks_open_idx           partial, status = 'open';
--   cleanup_tasks_recent_idx         leads with status.
--
--   create index if not exists is not a statement in Postgres, so each is
--   guarded on pg_indexes by name: a database a DBA already added one of
-- these to is not refused an identical index under a different name.

do $$
begin
    if not exists (select 1 from pg_indexes
                   where schemaname = 'public' and indexname = 'incident_tickets_incident_idx') then
        create index incident_tickets_incident_idx
            on incident_tickets (tenant_id, incident_id);
    end if;

    if not exists (select 1 from pg_indexes
                   where schemaname = 'public' and indexname = 'playbook_runs_incident_idx') then
        create index playbook_runs_incident_idx
            on playbook_runs (tenant_id, incident_id);
    end if;

    if not exists (select 1 from pg_indexes
                   where schemaname = 'public' and indexname = 'file_retrievals_device_idx') then
        create index file_retrievals_device_idx
            on file_retrievals (tenant_id, device_id);
    end if;

    if not exists (select 1 from pg_indexes
                   where schemaname = 'public' and indexname = 'cleanup_tasks_device_idx') then
        create index cleanup_tasks_device_idx
            on cleanup_tasks (tenant_id, device_id);
    end if;

    if not exists (select 1 from pg_indexes
                   where schemaname = 'public' and indexname = 'cleanup_tasks_finding_idx') then
        create index cleanup_tasks_finding_idx
            on cleanup_tasks (tenant_id, finding_id);
    end if;
end
$$;

-- # 2. The script library's grants and cascades
--
-- 0114's own header says scripts are "archived, never deleted, so run
-- history keeps its subject". The grants it wrote do not say that: they give
-- dlp_app delete and update on every one of the five tables, and the
-- foreign keys let that delete cascade into the audit trail. Deleting a
-- script today removes its versions, every run, and every target row with it;
-- the library loses what happened to the devices, which the header promises
-- it will not do.
--
-- The shape of the remedy is the 0002_rls.sql pattern:
--
--   the app role may read and append, never rewrite history.

-- 2a. Delete is revoked everywhere on the library: the design is "archived,
-- never deleted". The app role is left exactly what its code paths need and
-- nothing it does not use -- the 0002_rls.sql pattern, table by table:
--
--   script_runs          the app appends a run (CreateScriptRun) and reads it.
--                       Nothing updates or deletes one after it is written.
--                       Revoke update, delete; keep select, insert.
--   script_run_targets   the app appends a target and, when the device answers,
--                       writes the result back into it (SettleScriptTarget).
--                       Revoke delete only; the update is a live path.
--   script_versions      append-only from the app: a new version is inserted,
--                       the old one is read by runs and approvals, never
--                       rewritten. Revoke update, delete; keep select, insert.
--   scripts / settings   the app moves them (archive, current version, the
--                       upsert) but never removes one. Revoke delete only.
revoke update, delete on script_runs from dlp_app;
revoke delete on script_run_targets from dlp_app;
revoke update, delete on script_versions from dlp_app;
revoke delete on scripts from dlp_app;
revoke delete on script_settings from dlp_app;

-- 2b. The cascade out of scripts: archiving is the product's deletion. A
-- script's versions and the runs that named them are its history, and the
-- history outlives the library entry the way incident notes outlive the
-- incident's status. NO ACTION refuses the delete; an archived script's rows
-- stay until the tenant's own sweeps reach them.
alter table script_versions
    drop constraint script_versions_tenant_id_script_id_fkey,
    add constraint script_versions_tenant_id_script_id_fkey
        foreign key (tenant_id, script_id) references scripts (tenant_id, id);
alter table script_runs
    drop constraint script_runs_tenant_id_script_id_version_fkey,
    add constraint script_runs_tenant_id_script_id_version_fkey
        foreign key (tenant_id, script_id, version)
        references script_versions (tenant_id, script_id, version);

-- script_run_targets keeps its cascade into script_runs: a target row is the
-- per-device record of one run, and deleting the run takes its targets the
-- way a session's end takes its signals. The run itself is the record the
-- library promises to keep.
