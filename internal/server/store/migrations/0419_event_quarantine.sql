-- PRD quarantine action: the endpoint moved the file into its encrypted
-- vault (quarantine_id), or could not and still blocked it (quarantine_error).
alter table events add column if not exists quarantine_id text;
alter table events add column if not exists quarantine_error text;
