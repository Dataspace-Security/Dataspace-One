-- Remote connect: a technician helping a person at a device, with that
-- person's consent (docs/deploy/remote-connect.md).
--
-- 1. remote_connect_settings. Off until an owner turns it on. No row is the
--    default: off, unattended access off, recording off. While it is off no
--    role -- the owner's included -- can start a session, whatever its
--    permissions say.
--
-- 2. device_remote_tags. Unattended access is only ever possible on a device
--    an owner tagged server or kiosk: a machine nobody sits at, where there is
--    nobody to ask. A laptop is never one.
--
-- 3. remote_sessions. One row per session, from the technician's request to
--    its end: who, which device, why, what the person answered, what was
--    granted and used, and how long it lasted. The audit log carries the same
--    facts (remote.session.*); this row is what the console's history reads.
--    grant_token_hash is the SHA-256 of the per-session grant token, never
--    the token, and is cleared when the session ends: nothing that could
--    join a session outlives it.
--
-- 4. remote_session_signals. The WebRTC offer and answer in transit between
--    the technician's browser and the device. They carry ICE credentials and
--    DTLS fingerprints, so a row is deleted as soon as its recipient reads it,
--    and every row of a session when the session ends. Nothing here is a
--    record; it is a mailbox.

create table remote_connect_settings (
    tenant_id                uuid primary key references tenants (id) on delete cascade,
    enabled                  boolean not null default false,
    unattended_enabled       boolean not null default false,
    recording_enabled        boolean not null default false,
    recording_retention_days integer not null default 30
        constraint remote_connect_settings_retention_chk check (recording_retention_days between 1 and 90),
    updated_by               uuid,
    updated_at               timestamptz not null default now(),

    foreign key (tenant_id, updated_by) references users (tenant_id, id) on delete set null (updated_by)
);

create table device_remote_tags (
    tenant_id uuid not null references tenants (id) on delete cascade,
    device_id uuid not null,
    tag       text not null
        constraint device_remote_tags_tag_chk check (tag in ('server', 'kiosk')),
    set_by    uuid,
    set_at    timestamptz not null default now(),

    primary key (tenant_id, device_id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade,
    foreign key (tenant_id, set_by) references users (tenant_id, id) on delete set null (set_by)
);

create table remote_sessions (
    id                     uuid primary key,
    tenant_id              uuid not null references tenants (id) on delete cascade,
    device_id              uuid not null,
    -- The technician. Name and email are copied so the history still says
    -- who after the account is removed.
    technician_id          uuid,
    technician_email       text not null,
    technician_name        text not null default '',
    reason                 text not null default ''
        constraint remote_sessions_reason_len check (char_length(reason) <= 500),
    ticket                 text not null default ''
        constraint remote_sessions_ticket_len check (char_length(ticket) <= 100),
    capabilities_requested text[] not null default '{view}',
    capabilities_granted   text[] not null default '{}',
    capabilities_used      text[] not null default '{}',
    unattended             boolean not null default false,
    -- The two-person approval an unattended session waits on.
    approval_id            uuid,
    state                  text not null default 'requested'
        constraint remote_sessions_state_chk check (state in (
            'requested', 'prompted', 'accepted', 'denied', 'timed_out', 'active', 'ended')),
    consent                text not null default 'pending'
        constraint remote_sessions_consent_chk check (consent in (
            'pending', 'accepted', 'denied', 'timed_out', 'cancelled', 'unattended',
            'unavailable', 'approval_denied')),
    -- The desktop account whose helper answered, as the kernel named it.
    local_user             text not null default '',
    recorded               boolean not null default false,
    recording_expires_at   timestamptz,
    grant_token_hash       bytea
        constraint remote_sessions_token_hash_len check (grant_token_hash is null or octet_length(grant_token_hash) = 32),
    command_id             uuid,
    requested_at           timestamptz not null default now(),
    dispatched_at          timestamptz,
    prompt_by              timestamptz,
    prompted_at            timestamptz,
    decided_at             timestamptz,
    started_at             timestamptz,
    ended_at               timestamptz,
    expires_at             timestamptz not null,
    end_reason             text not null default ''
        constraint remote_sessions_end_reason_len check (char_length(end_reason) <= 64),
    ended_by               text not null default ''
        constraint remote_sessions_ended_by_chk check (ended_by in ('', 'technician', 'user', 'device', 'system')),

    constraint remote_sessions_has_reason check (reason <> '' or ticket <> ''),
    -- A finished session holds nothing that could rejoin it.
    constraint remote_sessions_terminal_no_token check (
        state not in ('denied', 'timed_out', 'ended') or grant_token_hash is null),
    constraint remote_sessions_terminal_has_end check (
        state not in ('denied', 'timed_out', 'ended') or ended_at is not null),
    unique (tenant_id, id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade,
    foreign key (tenant_id, technician_id) references users (tenant_id, id) on delete set null (technician_id)
);

-- One live session per device: a second technician waits, and the person is
-- never asked two questions at once.
create unique index remote_sessions_one_live_idx on remote_sessions (tenant_id, device_id)
    where state in ('requested', 'prompted', 'accepted', 'active');
create index remote_sessions_history_idx on remote_sessions (tenant_id, requested_at desc);
create index remote_sessions_device_idx on remote_sessions (tenant_id, device_id, requested_at desc);
-- The sweep: live sessions whose deadline may have passed.
create index remote_sessions_live_idx on remote_sessions (prompt_by, expires_at)
    where state in ('requested', 'prompted', 'accepted', 'active');

create table remote_session_signals (
    id         bigint generated always as identity primary key,
    tenant_id  uuid not null references tenants (id) on delete cascade,
    session_id uuid not null,
    sender     text not null
        constraint remote_session_signals_sender_chk check (sender in ('technician', 'device')),
    kind       text not null
        constraint remote_session_signals_kind_chk check (kind in ('offer', 'answer', 'bye')),
    body       text not null default ''
        constraint remote_session_signals_body_len check (char_length(body) <= 65536),
    created_at timestamptz not null default now(),

    foreign key (tenant_id, session_id) references remote_sessions (tenant_id, id) on delete cascade
);

create index remote_session_signals_session_idx on remote_session_signals (tenant_id, session_id, id);

do $$
declare
    t text;
begin
    foreach t in array array['remote_connect_settings', 'device_remote_tags', 'remote_sessions',
                             'remote_session_signals']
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

-- A session is a record: the app moves it through its states, never deletes
-- one. (The device's own deletion cascades, as for every per-device table.)
revoke delete on remote_sessions from dlp_app;

-- An unattended session always needs a second person (it is never a tenant's
-- choice to make it direct), through the same change approvals as the other
-- high-risk actions. The list is restated whole.
alter table change_approval_settings
    drop constraint change_approval_settings_action_check,
    add constraint change_approval_settings_action_check
        check (action in ('enforcement.disable', 'retention.change', 'billing.change', 'bundle.publish',
                          'agent.secrets.rotate', 'remote.unattended'));
alter table change_approvals
    drop constraint change_approvals_action_check,
    add constraint change_approvals_action_check
        check (action in ('enforcement.disable', 'retention.change', 'billing.change', 'bundle.publish',
                          'agent.secrets.rotate', 'remote.unattended'));

-- The owners hear when an unattended session starts (internal/server/notify
-- Kind). The list is restated whole: every kind before it is kept.
alter table notification_preferences drop constraint notification_preferences_kind_check;
alter table notification_preferences add constraint notification_preferences_kind_check check (kind in (
    'incident.assigned', 'incident.critical', 'incident.high',
    'approval.requested', 'incident.overdue', 'rollout.halted',
    'enforcement.disabled', 'weekly.summary',
    'breakglass.activated', 'breakglass.ended',
    'agent.tamper', 'device.coverage_gap',
    'adaptive.strict_repeat',
    'remote.unattended'));
