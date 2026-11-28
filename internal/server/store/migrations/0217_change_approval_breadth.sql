-- 0217: change-approval breadth (gaps-p8, GC6).
--
-- 1. The tenant's approval rules: how long a request stays approvable (it was
--    fixed at 24 hours), whether a policy publish needs a second person on
--    every ring or only to widen past the pilot ring, whether the security
--    approvals are locked on, and which roles are told a request is waiting.
-- 2. Two new actions a tenant can put behind a second person: making someone
--    an Owner or Admin, and changing an integration (SIEM, ticketing,
--    playbooks).
-- 3. A notification kind for "a change is waiting for your approval".

create table if not exists change_approval_policy (
    tenant_id       uuid primary key references tenants (id) on delete cascade,
    expiry_hours    integer not null default 24
        constraint change_approval_policy_expiry_check check (expiry_hours in (24, 72, 168)),
    -- all_rings: a publish waits for a second person before it starts.
    -- beyond_pilot: a publish starts on the pilot ring at once and stops there;
    -- widening it past the pilot ring waits for a second person.
    publish_scope   text not null default 'all_rings'
        constraint change_approval_policy_scope_check check (publish_scope in ('all_rings', 'beyond_pilot')),
    -- When on, agent.secrets.rotate and enforcement.disable are two-person and
    -- cannot be switched back to direct by anyone.
    security_locked boolean not null default false,
    -- Who is told a request is waiting: owners and admins, or owners only.
    notify_roles    text not null default 'owners_admins'
        constraint change_approval_policy_notify_check check (notify_roles in ('owners_admins', 'owners')),
    updated_by      uuid,
    updated_at      timestamptz not null default now(),

    foreign key (tenant_id, updated_by) references users (tenant_id, id) on delete set null (updated_by)
);

alter table change_approval_policy enable row level security;
alter table change_approval_policy force row level security;

drop policy if exists tenant_isolation on change_approval_policy;
create policy tenant_isolation on change_approval_policy
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on change_approval_policy to dlp_app, dlp_system;

-- The new actions, appended to both action checks the composable way 0117
-- set out: read the live constraint back and add only what is missing.
do $$
declare
    def    text;
    act    text;
    tbl    text;
    cname  text;
    acts   constant text[] := array['role.grant_admin', 'integration.change'];
begin
    foreach tbl in array array['change_approvals', 'change_approval_settings'] loop
        cname := tbl || '_action_check';
        foreach act in array acts loop
            select pg_get_constraintdef(c.oid) into def
            from pg_constraint c
            where c.conrelid = tbl::regclass and c.conname = cname;
            if def is null then
                raise exception '% not found', cname;
            end if;
            if position(act in def) = 0 then
                execute format('alter table %I drop constraint %I', tbl, cname);
                execute format('alter table %I add constraint %I ', tbl, cname)
                    || replace(def, 'ARRAY[', 'ARRAY[' || quote_literal(act) || '::text, ');
            end if;
        end loop;
    end loop;
end $$;

-- The notification kind, the 0118 way.
do $$
declare
    def text;
begin
    select pg_get_constraintdef(c.oid) into def
    from pg_constraint c
    where c.conrelid = 'notification_preferences'::regclass
      and c.conname = 'notification_preferences_kind_check';
    if def is null then
        raise exception 'notification_preferences_kind_check not found';
    end if;
    if position('change_approval.requested' in def) = 0 then
        execute 'alter table notification_preferences drop constraint notification_preferences_kind_check';
        execute 'alter table notification_preferences add constraint notification_preferences_kind_check '
            || replace(def, 'ARRAY[', 'ARRAY[''change_approval.requested''::text, ');
    end if;
end $$;
