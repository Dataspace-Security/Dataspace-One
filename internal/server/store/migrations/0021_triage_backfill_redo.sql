-- Redo the backfill 0009_triage.sql was supposed to perform and never did.
--
-- # What went wrong
--
-- 0009 added resolved_by and resolved_at to incidents and finished with:
--
--   update incidents set resolved_by = assigned_to, resolved_at = updated_at
--   where status = 'resolved' and assigned_to is not null;
--   update incidents set assigned_to = null where status = 'resolved';
--
-- Both matched zero rows, in every deployment, always. Migrations run as
-- dlp_migrate, and 0002_rls.sql puts every tenant-scoped table under FORCE ROW
-- LEVEL SECURITY -- deliberately, because a table owner is otherwise exempt and
-- that is the commonest way RLS ends up silently doing nothing. The migration
-- role is not exempt either, and it binds no tenant, so app_current_tenant() is
-- null and the policy matches nothing.
--
-- The statements succeeded. PostgreSQL does not consider "UPDATE 0" an error,
-- the migration was recorded as applied, and every incident resolved before 0009
-- kept the old shape: the person who closed it recorded in assigned_to, and
-- resolved_by null. Which is precisely the fact 0009's own comment says it was
-- preserving -- "an auditor asking who looked at a case in March had nothing to
-- read".
--
-- Found by the upgrade test added alongside this migration, which is the first
-- thing in this repository to apply a migration to a database that had rows in
-- it. Every test before it started from empty, where a backfill matching nothing
-- is indistinguishable from a backfill with nothing to do.
--
-- # Why 0009 is not simply edited
--
-- An applied migration's content is fixed. Editing it would change what a
-- database that has not yet upgraded receives while doing nothing for one that
-- has, and there is no checksum that would ever reveal the divergence. A
-- correction is its own file.
--
-- # How a data migration has to be written here
--
-- RLS is switched off for the table, for the duration of this transaction. ALTER
-- TABLE is transactional in PostgreSQL, so a failure anywhere below rolls the
-- disable back with everything else; there is no window in which the table is
-- left unprotected.
--
-- The alternatives were worse. Granting BYPASSRLS to dlp_migrate would remove
-- the property bootstrap.sql exists to state, permanently, for the sake of a
-- handful of statements. Looping over tenants with set_config would work but
-- puts the tenant boundary in the hands of a loop somebody has to write
-- correctly in every future migration.
alter table incidents disable row level security;

-- Only rows the original backfill would have taken and no others. An incident
-- resolved after 0009 already has resolved_by set by the application, and must
-- not be touched -- reassignment after resolution would otherwise be rewritten
-- as if the current assignee had closed it.
update incidents
set resolved_by = assigned_to,
    resolved_at = coalesce(resolved_at, updated_at)
where status = 'resolved'
  and assigned_to is not null
  and resolved_by is null;

update incidents
set assigned_to = null
where status = 'resolved'
  and resolved_by is not null;

alter table incidents enable row level security;
