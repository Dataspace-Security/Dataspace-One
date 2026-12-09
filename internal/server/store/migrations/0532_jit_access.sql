-- PRD 16: just-in-time access. A member asks for a time-boxed elevation --
-- to a built-in role's permissions, or to one named permission -- with a
-- reason; a different person approves it through change approvals (action
-- 'access.jit'); it ends on its own.
--
-- The generalisation of break-glass (0084): break-glass adds the admin set
-- at once for an emergency, this adds exactly what was asked for after a
-- second person agreed. Both are read on every request by the same
-- elevation hook (api.SetElevation), and both are decided in SQL against the
-- clock, so a stopped sweeper cannot leave one alive.
--
-- Rules in the schema:
--   * a reason of at least 15 characters;
--   * a window of at most 8 hours (jit_window), whatever Go asks for;
--   * the target is a built-in role below owner or a dotted permission;
--     what that permission may be (never the governance acts) is Go's
--     (rbac.JITGrantable), since the catalogue lives there.
-- ended_audited makes the expiry sweep idempotent on every replica.

create table jit_grants (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    id            uuid not null,
    user_id       uuid not null,
    kind          text not null check (kind in ('role', 'permission')),
    target        text not null check (char_length(target) between 3 and 64),
    reason        text not null check (length(btrim(reason)) >= 15),
    approval_id   uuid,
    approved_by   uuid,
    starts_at     timestamptz not null default now(),
    expires_at    timestamptz not null,
    revoked_at    timestamptz,
    revoked_by    uuid,
    end_reason    text not null default '',
    ended_audited boolean not null default false,

    primary key (tenant_id, id),
    constraint jit_window check (expires_at > starts_at and expires_at <= starts_at + interval '8 hours'),
    constraint jit_role_target check (kind <> 'role' or target in ('admin', 'analyst', 'auditor')),
    constraint jit_perm_target check (kind <> 'permission' or target ~ '^[a-z_]+(\.[a-z_]+)+$'),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade
);

create index jit_grants_user_idx on jit_grants (tenant_id, user_id, expires_at);
create index jit_grants_unaudited_idx on jit_grants (expires_at) where not ended_audited;

alter table jit_grants enable row level security;
alter table jit_grants force row level security;
create policy tenant_isolation on jit_grants
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update on jit_grants to dlp_app, dlp_system;

-- The change-approval action that carries a request. Widened the way 0131
-- and 0217 widened it: read the live constraint and add the value.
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
    if position('access.jit' in def) = 0 then
        execute 'alter table change_approvals drop constraint change_approvals_action_check';
        execute 'alter table change_approvals add constraint change_approvals_action_check '
            || replace(def, 'ARRAY[', 'ARRAY[''access.jit''::text, ');
    end if;
end $$;
