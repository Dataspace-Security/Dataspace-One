-- 0117: repair the change-approval action sets after a cross-branch clobber.
--
-- 0112 (patching live), 0114 (script library) and 0115 (remote connect) each
-- added a change-approval action. 0114 did it the composable way -- it read the
-- constraint back and appended the new action. 0112 and 0115 instead restated
-- the *whole* list from their own branch base, which is safe on that branch but
-- wrong once the two land on the same main: migrations run in numeric order,
-- so 0115 (last) wins and its static list drops the actions 0112 and 0114 added
-- (patch.expedite, script.run.high). Inserting a high-tier script approval then
-- violates change_approvals_action_check and the console answers 500.
--
-- This migration re-adds the clobbered actions without depending on order or on
-- the prior state: each DO block reads the live constraint back and, only if the
-- action is missing, appends it. Idempotent and composable with a later
-- migration that appends its own action the same way.

-- change_approvals: every action a request can carry (store.ChangeAction).
do $$
declare def text;
begin
    select pg_get_constraintdef(c.oid) into def
    from pg_constraint c
    where c.conrelid = 'change_approvals'::regclass and c.conname = 'change_approvals_action_check';
    if def is null then
        raise exception 'change_approvals_action_check not found';
    end if;
    if position('patch.expedite' in def) = 0 then
        execute 'alter table change_approvals drop constraint change_approvals_action_check';
        execute 'alter table change_approvals add constraint change_approvals_action_check '
            || replace(def, 'ARRAY[', 'ARRAY[''patch.expedite''::text, ');
    end if;
    select pg_get_constraintdef(c.oid) into def
    from pg_constraint c
    where c.conrelid = 'change_approvals'::regclass and c.conname = 'change_approvals_action_check';
    if position('script.run.high' in def) = 0 then
        execute 'alter table change_approvals drop constraint change_approvals_action_check';
        execute 'alter table change_approvals add constraint change_approvals_action_check '
            || replace(def, 'ARRAY[', 'ARRAY[''script.run.high''::text, ');
    end if;
end $$;

-- change_approval_settings: the actions a tenant can choose a direct /
-- two-person mode for. That set excludes the two "always a second person"
-- actions (script.run.high and remote.unattended), which never have a mode, so
-- only patch.expedite belongs here (0112 added it; 0115 clobbered it off).
do $$
declare def text;
begin
    select pg_get_constraintdef(c.oid) into def
    from pg_constraint c
    where c.conrelid = 'change_approval_settings'::regclass and c.conname = 'change_approval_settings_action_check';
    if def is null then
        raise exception 'change_approval_settings_action_check not found';
    end if;
    if position('patch.expedite' in def) = 0 then
        execute 'alter table change_approval_settings drop constraint change_approval_settings_action_check';
        execute 'alter table change_approval_settings add constraint change_approval_settings_action_check '
            || replace(def, 'ARRAY[', 'ARRAY[''patch.expedite''::text, ');
    end if;
end $$;
