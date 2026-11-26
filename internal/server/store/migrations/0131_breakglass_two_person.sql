-- 0131: the owner-set break-glass rules (S11 "Break-glass" review item).
--
-- 1. tenant_identity_settings gains the break-glass rules:
--
--    * breakglass_two_person: when an owner turns it on, activating
--      break-glass no longer takes effect at once. The activation still owes
--      the requester's own step-up and reason, but it is queued in
--      change_approvals (0083's queue) as 'breakglass.activate' and takes
--      effect only when a SECOND, different, step-up-proven owner or admin
--      approves it. The no-self-approval CHECK 0083 wrote on change_approvals
--      keeps holding. Default off: current tenants keep today's behaviour.
--
--    * breakglass_max_minutes: the time-box of an elevation session -- the
--      longest a grant may last in this workspace, on both the direct and
--      the queued path. It only ever tightens: 0084's bg_window CHECK keeps
--      the schema ceiling at two hours, so a stored value can never be what
--      makes a longer grant possible. Default 120 = today's limit; the
--      30..120 range is enforced here so Go can read a value and trust it.
--
-- 2. The 'breakglass.activate' action joins the actions a pending change
--    request may carry (0117's order-free way: read the live constraint,
--    append only if absent). It is deliberately NOT a change-approval
--    *setting* -- the two-person rule for it is the owner's choice on the
--    identity settings, not an administrator's per-action mode, so
--    change_approval_settings' action check is left alone.
--
-- 3. 'breakglass.requested' joins the notification kinds (0118's union
--    style): while the two-person rule is on, the pending request is what
--    alerts every owner and administrator before anything elevates anyone,
--    and 'breakglass.activated' still fires the moment it activates.

do $$
begin
    if not exists (
        select 1 from information_schema.columns
        where table_name = 'tenant_identity_settings' and column_name = 'breakglass_two_person') then
        alter table tenant_identity_settings
            add column breakglass_two_person boolean not null default false;
    end if;
end $$;

do $$
begin
    if not exists (
        select 1 from information_schema.columns
        where table_name = 'tenant_identity_settings' and column_name = 'breakglass_max_minutes') then
        alter table tenant_identity_settings
            add column breakglass_max_minutes integer not null default 120
            constraint tenant_identity_settings_breakglass_max_chk
            check (breakglass_max_minutes between 30 and 120);
    end if;
end $$;

do $$
declare def text;
begin
    select pg_get_constraintdef(c.oid) into def
    from pg_constraint c
    where c.conrelid = 'change_approvals'::regclass
      and c.conname = 'change_approvals_action_check';
    if def is null then
        raise exception 'change_approvals_action_check not found';
    end if;
    if position('breakglass.activate' in def) = 0 then
        execute 'alter table change_approvals drop constraint change_approvals_action_check';
        execute 'alter table change_approvals add constraint change_approvals_action_check '
            || replace(def, 'ARRAY[', 'ARRAY[''breakglass.activate''::text, ');
    end if;
end $$;

do $$
declare
    def   text;
    kind text;
    kinds constant text[] := array[
        'breakglass.requested'
    ];
begin
    select pg_get_constraintdef(c.oid) into def
    from pg_constraint c
    where c.conrelid = 'notification_preferences'::regclass
      and c.conname = 'notification_preferences_kind_check';
    if def is null then
        raise exception 'notification_preferences_kind_check not found';
    end if;
    if position('ARRAY[' in def) = 0 then
        raise exception 'unexpected notification_preferences_kind_check: %', def;
    end if;
    foreach kind in array kinds loop
        if position(kind in def) = 0 then
            execute 'alter table notification_preferences drop constraint notification_preferences_kind_check';
            execute 'alter table notification_preferences add constraint notification_preferences_kind_check '
                || replace(def, 'ARRAY[', 'ARRAY[' || quote_literal(kind) || '::text, ');
            select pg_get_constraintdef(c.oid) into def
            from pg_constraint c
            where c.conrelid = 'notification_preferences'::regclass
              and c.conname = 'notification_preferences_kind_check';
        end if;
    end loop;
end $$;
