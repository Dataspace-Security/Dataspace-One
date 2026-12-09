-- 0419 added quarantine_id and quarantine_error to events only. The partition
-- sweep archives protected rows with `insert into events_archive select *`,
-- so the archive must carry the same columns in the same order, or every
-- archiving drop fails.
alter table events_archive add column if not exists quarantine_id text;
alter table events_archive add column if not exists quarantine_error text;
