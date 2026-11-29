-- 0216: agent security detail (gaps-p8, GC5).
--
-- Security controls shows when device certificates expire, a schedule that
-- rotates agent secrets on its own, separate rotation of uninstall codes and
-- of certificates, and a standing "hold at pilot" mode for agent updates.
--
-- 1. Separate rotation clocks. secrets_rotated_at has meant "certificates
--    issued before this are renewed, and the uninstall code generation moved
--    on" -- both at once. certs_rotated_at is now the certificate cutoff the
--    heartbeat reads; codes_rotated_at says when the code generation last
--    moved. Rotating everything sets all three, so existing behaviour holds,
--    and both are backfilled from the old column.

alter table agent_security_settings
    add column if not exists certs_rotated_at timestamptz,
    add column if not exists codes_rotated_at timestamptz;

-- The migration runs with no tenant bound, so RLS would match no row; lift it
-- for the backfill alone (0021's pattern) and put it back.
alter table agent_security_settings disable row level security;

update agent_security_settings
set certs_rotated_at = coalesce(certs_rotated_at, secrets_rotated_at),
    codes_rotated_at = coalesce(codes_rotated_at, secrets_rotated_at)
where secrets_rotated_at is not null;

alter table agent_security_settings enable row level security;

-- 2. The tenant's standing choices. A separate table, not columns on
--    agent_security_settings, because that row only exists once an uninstall
--    key has been made, and a schedule or an update hold is meaningful before.
create table if not exists agent_security_policy (
    tenant_id          uuid primary key references tenants (id) on delete cascade,
    -- Rotate every agent secret on a schedule: the sweep rotates once the last
    -- rotation (or the moment the schedule was switched on) is this old.
    auto_rotate        boolean not null default false,
    rotate_every_days  integer not null default 90
        constraint agent_security_policy_every_check check (rotate_every_days in (30, 90, 180, 365)),
    auto_rotate_since  timestamptz,
    -- automatic: agent updates widen ring by ring as their health allows.
    -- hold_at_pilot: no agent update widens past the ring it is on until the
    -- mode goes back to automatic (store.AdvanceAgentUpdate refuses).
    update_mode        text not null default 'automatic'
        constraint agent_security_policy_mode_check check (update_mode in ('automatic', 'hold_at_pilot')),
    held_at            timestamptz,
    held_by            uuid,
    updated_by         uuid,
    updated_at         timestamptz not null default now(),

    foreign key (tenant_id, held_by) references users (tenant_id, id) on delete set null (held_by),
    foreign key (tenant_id, updated_by) references users (tenant_id, id) on delete set null (updated_by)
);

alter table agent_security_policy enable row level security;
alter table agent_security_policy force row level security;

drop policy if exists tenant_isolation on agent_security_policy;
create policy tenant_isolation on agent_security_policy
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on agent_security_policy to dlp_app, dlp_system;
