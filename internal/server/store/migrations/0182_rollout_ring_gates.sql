-- 0182: per-ring gate settings (gap GA29).
--
-- A publish speed (0094) sets one rule for every ring: Standard soaks 30
-- minutes per ring and widens on its own, Cautious waits for a person at
-- every ring. An owner who wants "leave the pilot ring on its own after a
-- day, but a person decides when it goes to everyone" had no way to say so.
--
-- One row per gate a tenant has set. The gate after ring N is what a rollout
-- must pass to leave ring N; the last ring (general, 4) has no gate after it.
-- A ring with no row behaves exactly as before.
--
-- These settings can only make a rollout MORE careful, never less, so every
-- promotion safety check stays what it was (internal/server/rollout):
--   * mode 'manual' makes a ring wait for a person even on a Standard
--     rollout; 'auto' changes nothing (a Cautious rollout still waits);
--   * soak_seconds lengthens the ring's soak; it can never shorten it below
--     the built-in 30 minutes (rollout.Soak), hence the floor in the CHECK;
--   * the reporting floor, the health gate, the impact gate and the
--     promotion window apply exactly as before;
--   * an Emergency publish -- already approved by a second person, made to
--     reach the fleet now -- is not slowed by them.

create table if not exists rollout_ring_gates (
    tenant_id    uuid        not null references tenants (id) on delete cascade,
    ring         smallint    not null
        constraint rollout_ring_gates_ring_check check (ring between 0 and 3),
    mode         text        not null default 'auto'
        constraint rollout_ring_gates_mode_check check (mode in ('auto', 'manual')),
    -- Null keeps the rollout's own soak. 30 minutes to 14 days.
    soak_seconds integer
        constraint rollout_ring_gates_soak_check check (soak_seconds between 1800 and 1209600),
    updated_by   uuid,
    updated_at   timestamptz not null default now(),

    primary key (tenant_id, ring)
);

alter table rollout_ring_gates enable row level security;
alter table rollout_ring_gates force row level security;

do $$
begin
    if not exists (
        select 1 from pg_policies
        where tablename = 'rollout_ring_gates' and policyname = 'tenant_isolation') then
        create policy tenant_isolation on rollout_ring_gates
            using (tenant_id = app_current_tenant())
            with check (tenant_id = app_current_tenant());
    end if;
end $$;

grant select, insert, update, delete on rollout_ring_gates to dlp_app, dlp_system;
