-- Bootstrap: run once per database, as a superuser, BEFORE the first migration.
--
-- Role creation is deliberately not part of the migration set. Migrations run as
-- an unprivileged owner in production; creating roles (and BYPASSRLS in
-- particular) needs privileges that role must not have.
--
-- The security model:
--
--   dlp_migrate  owns the schema and runs migrations. Subject to RLS anyway,
--                because every table is FORCE ROW LEVEL SECURITY -- a table
--                owner is otherwise exempt, which is the single most common way
--                RLS ends up silently doing nothing.
--
--   dlp_app      the role every request handler uses. Subject to RLS. Has no
--                DDL rights, and no UPDATE/DELETE on the append-only tables.
--
--   dlp_system   BYPASSRLS, for the handful of operations that are genuinely
--                cross-tenant: creating a tenant, resolving an enrollment
--                token, retention sweeps. Held in a separate connection pool so
--                that reaching for it is visible in code review.
--
-- Passwords come from whoever invokes this file, via psql -v: deploy/bootstrap.sh
-- passes migrate_password/app_password/system_password from the air-gap
-- compose manifest's own DLP_MIGRATE_PASSWORD/DLP_APP_PASSWORD/DLP_SYSTEM_PASSWORD
-- (which compose.yml already refuses to start without). Left unset -- a bare
-- `psql -f deploy/bootstrap.sql`, which is exactly what README's local-dev
-- walkthrough documents and what deploy/docker-compose.yml's postgres service
-- has no mechanism to pass -v flags to at all -- each defaults to
-- 'change-me-in-production', the same literal every local-dev connection
-- string in this repository already uses for a database nobody is meant to
-- point at real tenant data. Either way every deployment gets a real value:
-- the air-gap manifest cannot start without one, so this is never the
-- silent, both-are-"unset" case that would leave the choice looking made
-- when nothing was actually decided.
--
-- The passwords cannot be spliced into `create role ... password :'app_password'`
-- directly: psql's :'var' substitution operates on the script text before
-- sending it, and does not reach inside a dollar-quoted do $$ ... $$ body --
-- verified by trying exactly that and getting a syntax error at the `:`, not
-- a silently-wrong password. Routed through a session-local GUC instead,
-- which *is* visible inside the block, and applied with format('%L') so a
-- password containing a quote or a $ cannot break out of the statement it is
-- quoted into.
\if :{?migrate_password}
\else
\set migrate_password 'change-me-in-production'
\endif
\if :{?app_password}
\else
\set app_password 'change-me-in-production'
\endif
\if :{?system_password}
\else
\set system_password 'change-me-in-production'
\endif

set my.bootstrap_migrate_password = :'migrate_password';
set my.bootstrap_app_password = :'app_password';
set my.bootstrap_system_password = :'system_password';

do $$
begin
  if not exists (select from pg_roles where rolname = 'dlp_migrate') then
    execute format('create role dlp_migrate login password %L',
      current_setting('my.bootstrap_migrate_password'));
  end if;

  if not exists (select from pg_roles where rolname = 'dlp_app') then
    execute format('create role dlp_app login password %L',
      current_setting('my.bootstrap_app_password'));
  end if;

  if not exists (select from pg_roles where rolname = 'dlp_system') then
    execute format('create role dlp_system login bypassrls password %L',
      current_setting('my.bootstrap_system_password'));
  end if;
end
$$;

-- The schema belongs to dlp_migrate; the other two only ever use it.
alter schema public owner to dlp_migrate;
grant usage on schema public to dlp_app, dlp_system;

-- Neither runtime role may create objects.
revoke create on schema public from public, dlp_app, dlp_system;
