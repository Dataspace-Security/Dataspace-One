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

do $$
begin
  if not exists (select from pg_roles where rolname = 'dlp_migrate') then
    create role dlp_migrate login password 'change-me-in-production';
  end if;

  if not exists (select from pg_roles where rolname = 'dlp_app') then
    create role dlp_app login password 'change-me-in-production';
  end if;

  if not exists (select from pg_roles where rolname = 'dlp_system') then
    create role dlp_system login bypassrls password 'change-me-in-production';
  end if;
end
$$;

-- The schema belongs to dlp_migrate; the other two only ever use it.
alter schema public owner to dlp_migrate;
grant usage on schema public to dlp_app, dlp_system;

-- Neither runtime role may create objects.
revoke create on schema public from public, dlp_app, dlp_system;
