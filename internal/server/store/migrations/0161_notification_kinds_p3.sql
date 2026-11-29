-- Four more notification kinds (gaps-p3: GA3), and the claim table that
-- makes each of their notices go out once.
--
--   patch.kev        a known-exploited (CISA KEV) patch is still missing
--   rollout.waiting  a bundle passed every gate at a ring and waits for a
--                    person to promote it
--   siem.delivery    a SIEM destination stopped delivering, or resumed
--   member.joined    someone accepted an invitation
--
-- The preference check is widened the way 0118 does it: an idempotent union
-- that reads the live constraint back and inserts only what is missing, so
-- it composes with any other migration adding its own kind the same way.

do $$
declare
    def   text;
    kind text;
    kinds constant text[] := array[
        'patch.kev', 'rollout.waiting', 'siem.delivery', 'member.joined'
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

-- A notice that must go out once per fact -- this patch missing, this ring
-- waiting, this outage -- is claimed here first. The insert that wins the
-- primary key sends it; every other replica's sweep, and every later pass,
-- finds the claim and does not.
create table if not exists notification_claims (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    kind       text not null
        constraint notification_claims_kind_len check (length(kind) <= 64),
    claim_key  text not null
        constraint notification_claims_key_len check (length(claim_key) <= 300),
    claimed_at timestamptz not null default now(),
    primary key (tenant_id, kind, claim_key)
);

alter table notification_claims enable row level security;
alter table notification_claims force row level security;

create policy tenant_isolation on notification_claims
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on notification_claims to dlp_app, dlp_system;

-- The feed filtered by kind (the inbox tabs), newest first.
create index if not exists notifications_user_kind_idx
    on notifications (tenant_id, user_id, kind, created_at desc);
