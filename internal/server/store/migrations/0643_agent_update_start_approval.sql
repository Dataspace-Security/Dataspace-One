-- 0643: starting an agent update joins the change-approval actions (v2
-- release model, plan item 10). An emergency-speed start always needs a second
-- person; a workspace can put every start behind one, as it can a policy
-- publish (bundle.publish). Appended to both action checks the 0117 way.
do $$
declare
    def    text;
    tbl    text;
    cname  text;
begin
    foreach tbl in array array['change_approvals', 'change_approval_settings'] loop
        cname := tbl || '_action_check';
        select pg_get_constraintdef(c.oid) into def
        from pg_constraint c
        where c.conrelid = tbl::regclass and c.conname = cname;
        if def is null then
            raise exception '% not found', cname;
        end if;
        if position('agentupdate.start' in def) = 0 then
            execute format('alter table %I drop constraint %I', tbl, cname);
            execute format('alter table %I add constraint %I ', tbl, cname)
                || replace(def, 'ARRAY[', 'ARRAY[' || quote_literal('agentupdate.start') || '::text, ');
        end if;
    end loop;
end $$;
