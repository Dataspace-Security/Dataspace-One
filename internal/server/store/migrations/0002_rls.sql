-- Row-level security. This file is the tenant boundary; see docs/adr/0003-multi-tenancy.md.
--
-- Three things here are easy to get subtly wrong, and each one fails silently:
--
--   1. FORCE ROW LEVEL SECURITY. Without it the table owner is exempt, so RLS
--      appears to work in production and does nothing in every dev environment
--      where the app connects as the owner.
--
--   2. WITH CHECK as well as USING. USING filters reads; without WITH CHECK a
--      tenant can INSERT or UPDATE rows carrying someone else's tenant_id.
--
--   3. The empty-string case. After RESET, current_setting can return '' rather
--      than NULL, and ''::uuid raises rather than yielding no rows. NULLIF makes
--      the unset case behave as "no tenant" -- which matches no row, so the
--      failure mode is zero results rather than an error or a leak.

create function app_current_tenant() returns uuid
    language sql
    stable
    -- Empty search_path: this function is consulted by every policy, so it must
    -- not be shadowable by a caller-controlled search_path.
    set search_path = ''
as $$
select nullif(current_setting('app.tenant_id', true), '')::uuid
$$;

comment on function app_current_tenant() is
    'Tenant for the current transaction. Set by store.DB.InTenant via '
    'set_config(..., is_local => true) so it cannot outlive the transaction '
    'or leak to the next borrower of a pooled connection.';

-- A tenant sees exactly its own row in tenants; every other table is filtered
-- on tenant_id.
alter table tenants enable row level security;
alter table tenants force row level security;
create policy tenant_self on tenants
    using (id = app_current_tenant())
    with check (id = app_current_tenant());

do $$
declare
    t text;
begin
    foreach t in array array[
        'users', 'device_groups', 'devices', 'policies',
        'policy_versions', 'incidents', 'audit_log'
        ]
        loop
            execute format('alter table %I enable row level security', t);
            execute format('alter table %I force row level security', t);
            execute format($p$
                create policy tenant_isolation on %I
                    using (tenant_id = app_current_tenant())
                    with check (tenant_id = app_current_tenant())
                $p$, t);
        end loop;
end
$$;

grant select, insert, update, delete on all tables in schema public to dlp_app;
grant select, insert, update, delete on all tables in schema public to dlp_system;
grant execute on function app_current_tenant() to dlp_app, dlp_system;

-- Append-only tables. Enforced by the grant, not by convention: an application
-- bug, a compromised handler, and a curious operator all hit the same wall.
revoke update, delete on policy_versions from dlp_app;
revoke update, delete on audit_log from dlp_app;

-- dlp_system exists to cross tenant boundaries, not to rewrite history.
revoke update, delete on audit_log from dlp_system;

-- The migration ledger is not application data. The grant above is a blanket
-- "all tables in schema", so take it back explicitly.
do $$
begin
    if exists (select from pg_tables where schemaname = 'public' and tablename = 'schema_migrations') then
        revoke all on schema_migrations from dlp_app, dlp_system;
        grant select on schema_migrations to dlp_app, dlp_system;
    end if;
end
$$;
