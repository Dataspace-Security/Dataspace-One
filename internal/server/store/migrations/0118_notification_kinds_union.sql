-- 0118: repair notification_preferences_kind_check after a cross-branch clobber.
--
-- 0115 (remote connect) restated the whole notification kinds list from its own
-- branch base. Safe on that branch, wrong on the merged main: migrations run in
-- numeric order, so 0115's static list wins and drops the two kinds 0113 added
-- and the code still emits -- device.isolated and fim.changes (internal/server/
-- notify). Saving a notification preference for either kind then violates the
-- check constraint.
--
-- This migration re-adds every notify.Kind the product can emit, only if it is
-- missing -- an idempotent union that does not depend on migration order and
-- composes with a later migration that adds its own kind the same way. Each
-- DO block reads the live constraint definition back (which is the whole
-- CHECK (...) expression) and, if the kind is absent, drops and re-adds it with
-- the kind inserted into the ARRAY, exactly the way 0117 does for the
-- change-approval actions.

do $$
declare
    def   text;
    kind text;
    kinds constant text[] := array[
        'device.isolated', 'fim.changes'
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
