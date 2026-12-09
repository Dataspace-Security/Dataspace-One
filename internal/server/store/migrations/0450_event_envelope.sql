-- 0450: the rest of the common event envelope (PRD 50).
--
-- An event already carried schema-ish facts (event_id, device_id,
-- occurred_at, actor, classification, the policy version, agent_version) and
-- the server's own tenant_id and received_at. What it did not carry:
--
--   envelope_schema   protocol.Event.Schema as the agent sent it. 0 or 1 is an
--                     agent older than the fields below, whose events the
--                     server filled in; 2 is one that sent them. Null for
--                     rows stored before this migration.
--   correlation_id    one id per user action, shared by every event of it (the
--                     files of one copy, one upload, one print job). Chosen by
--                     the agent, opaque here, indexed so the console can say
--                     "this event is one of 40 from the same action".
--   severity          low / medium / high / critical. The agent's when it
--                     sent one; otherwise derived at ingest from the verdict,
--                     the label and the risk score (ingest.Service.validate,
--                     store.IngestEvent). Null for rows stored before this
--                     migration: deriving it for history would be a guess
--                     about scoring rules that were different then.
--   source_component  which part of the agent produced it (a collector, or
--                     the shim / browser / AI proxy channel).
--   os, os_version    the endpoint's operating system: the agent's, or the
--                     device record's when the agent did not say.
--   provenance        observed / inferred / admin_entered (the PRD's
--                     data-quality rule). Every agent event is observed or
--                     inferred; ingest refuses admin_entered from an endpoint.
--                     Existing rows default to observed, which is what every
--                     one of them was.
--
-- events_archive gets the same columns in the same order: the partition sweep
-- archives with `insert into events_archive select *` (see 0424).

alter table events add column if not exists envelope_schema smallint;
alter table events add column if not exists correlation_id text;
alter table events add column if not exists severity text;
alter table events add column if not exists source_component text;
alter table events add column if not exists os text;
alter table events add column if not exists os_version text;
alter table events add column if not exists provenance text not null default 'observed';

alter table events_archive add column if not exists envelope_schema smallint;
alter table events_archive add column if not exists correlation_id text;
alter table events_archive add column if not exists severity text;
alter table events_archive add column if not exists source_component text;
alter table events_archive add column if not exists os text;
alter table events_archive add column if not exists os_version text;
alter table events_archive add column if not exists provenance text not null default 'observed';

-- Bounds and vocabularies, added NOT VALID for the reason 0152 gives: the
-- lock is for the catalogue change only, every new and updated row is still
-- checked, and every existing row (null, or the 'observed' default) passes.
do $$
begin
    if not exists (select 1 from pg_constraint where conname = 'events_severity_check') then
        alter table events add constraint events_severity_check
            check (severity is null or severity in ('low', 'medium', 'high', 'critical')) not valid;
    end if;
    if not exists (select 1 from pg_constraint where conname = 'events_provenance_check') then
        alter table events add constraint events_provenance_check
            check (provenance in ('observed', 'inferred', 'admin_entered')) not valid;
    end if;
    if not exists (select 1 from pg_constraint where conname = 'events_correlation_id_check') then
        alter table events add constraint events_correlation_id_check
            check (correlation_id is null or char_length(correlation_id) <= 128) not valid;
    end if;
    if not exists (select 1 from pg_constraint where conname = 'events_source_component_check') then
        alter table events add constraint events_source_component_check
            check (source_component is null or char_length(source_component) <= 64) not valid;
    end if;
end$$;

-- "Every event of this action": partial, so the rows from before this
-- migration (all null) cost nothing.
create index if not exists events_correlation_idx
    on events (tenant_id, correlation_id)
    where correlation_id is not null;

-- IngestEvent raises a derived severity to the risk band once the event is
-- scored, in the same statement that attaches it to its incident; the
-- application role may update that column and no other new one.
grant update (severity) on events to dlp_app;
