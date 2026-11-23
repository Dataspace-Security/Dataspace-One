-- Tamper protection, per-device uninstall codes, signed agent settings and
-- the "rotate every agent secret" switch.
--
-- The lessons are from the 2024 AnyDesk and ScreenConnect breaches: sign what
-- the server tells agents, do not keep connection secrets in one central
-- place, and keep a switch that rotates them all.
--
-- agent_security_settings is one row per tenant, absent until someone first
-- touches Security controls; no row means tamper protection is off and no
-- settings document is ever sent, which is how every tenant behaved before
-- this migration.
--
-- No uninstall code is stored. uninstall_key_sealed is 32 random bytes sealed
-- under the deployment key (the same sealer as the CA and bundle signing keys,
-- and listed in store/sealed.go so a KEK rotation re-seals it); a device's code
-- is HMAC(key, device, generation), computed when an administrator reveals it.
-- Agents receive a salted verifier, never the code (internal/uninstallcode).
--
-- previous_key_sealed is the key before the last rotation, kept so a device
-- that has not checked in since can still be removed with the code it actually
-- accepts. Only one generation back: a device two rotations behind needs the
-- new code after it next checks in.
create table agent_security_settings (
    tenant_id           uuid primary key references tenants (id) on delete cascade,
    tamper_protection   boolean not null default false,
    -- Bumped on every change; it is the Seq of the signed settings document,
    -- and an agent applies only a document newer than the one it holds.
    version             bigint  not null default 1
        constraint agent_security_settings_version_check check (version >= 1),
    code_generation     integer not null default 1
        constraint agent_security_settings_generation_check check (code_generation >= 1),
    uninstall_key_sealed bytea  not null,
    previous_key_sealed  bytea,
    -- Certificates issued before this are renewed on the device's next
    -- heartbeat. Null until the first rotation.
    secrets_rotated_at  timestamptz,
    rotated_by          uuid,
    updated_by          uuid,
    updated_at          timestamptz not null default now()
);

-- What each device last said about its settings and its own integrity. One
-- row per device, written by the heartbeat; absent for a device that has
-- never reported (an older agent).
create table device_agent_state (
    tenant_id        uuid not null references tenants (id) on delete cascade,
    device_id        uuid not null,
    settings_seq     bigint  not null default 0,
    code_generation  integer not null default 0,
    tamper_protected boolean not null default false,
    tamper_detected  boolean not null default false,
    tamper_reason    text
        constraint device_agent_state_reason_length check (char_length(tamper_reason) <= 500),
    -- When the current tamper_detected=true began; null while clean.
    tamper_since     timestamptz,
    updated_at       timestamptz not null default now(),

    primary key (tenant_id, device_id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

-- Tamper events: a refused or authorised uninstall, a config edited on disk,
-- the service's hardening removed. Append-only history; the console reads the
-- recent ones and the "Needs you" strip counts the unacknowledged.
create table device_tamper_reports (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    device_id    uuid not null,
    kind         text not null
        constraint device_tamper_reports_kind_check check (kind in (
            'config_tampered', 'uninstall_refused', 'uninstall_authorized', 'service_tampered')),
    detail       text not null default ''
        constraint device_tamper_reports_detail_length check (char_length(detail) <= 500),
    generation   integer,
    occurred_at  timestamptz not null,
    received_at  timestamptz not null default now(),
    acknowledged_at timestamptz,
    acknowledged_by uuid,

    unique (tenant_id, id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);
create index device_tamper_reports_device_idx on device_tamper_reports (tenant_id, device_id, received_at desc);
create index device_tamper_reports_open_idx on device_tamper_reports (tenant_id, received_at desc)
    where acknowledged_at is null;

do $$
declare
    t text;
begin
    foreach t in array array['agent_security_settings', 'device_agent_state', 'device_tamper_reports']
        loop
            execute format('alter table %I enable row level security', t);
            execute format('alter table %I force row level security', t);
            execute format($p$
                create policy tenant_isolation on %I
                    using (tenant_id = app_current_tenant())
                    with check (tenant_id = app_current_tenant())
                $p$, t);
            execute format('grant select, insert, update, delete on %I to dlp_app, dlp_system', t);
        end loop;
end
$$;

-- Reports are history: the app may mark one acknowledged, never rewrite or
-- delete it.
revoke delete on device_tamper_reports from dlp_app;

-- Rotating every agent secret joins the actions a tenant can put behind a
-- second person.
alter table change_approval_settings
    drop constraint change_approval_settings_action_check,
    add constraint change_approval_settings_action_check
        check (action in ('enforcement.disable', 'retention.change', 'billing.change', 'bundle.publish',
                          'agent.secrets.rotate'));
alter table change_approvals
    drop constraint change_approvals_action_check,
    add constraint change_approvals_action_check
        check (action in ('enforcement.disable', 'retention.change', 'billing.change', 'bundle.publish',
                          'agent.secrets.rotate'));

-- The notification a tamper report raises (internal/server/notify Kind).
alter table notification_preferences drop constraint notification_preferences_kind_check;
alter table notification_preferences add constraint notification_preferences_kind_check check (kind in (
    'incident.assigned', 'incident.critical', 'incident.high',
    'approval.requested', 'incident.overdue', 'rollout.halted',
    'enforcement.disabled', 'weekly.summary',
    'breakglass.activated', 'breakglass.ended',
    'agent.tamper'));
