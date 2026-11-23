-- Approved exceptions reach the device, and offline one-time codes.
--
-- 0101 let a person stopped in the browser ask for an exception; approving
-- one only recorded the decision. This makes the approval a grant: a
-- time-boxed exception to that policy, on that device, for that person when
-- the request named one, optionally narrowed to the destination asked about.
-- The device learns of it in a per-device document signed with the tenant
-- key it pinned at enrolment (protocol.ExceptionGrants), and enforces the
-- expiry on its own clock.
--
-- And for a device that cannot reach the server: an administrator generates
-- a one-time code for device + policy + time box, reads it out, and the agent
-- verifies it offline (internal/exceptioncode). No code is stored -- it is
-- derived, like an uninstall code -- only that one was issued, by whom and
-- until when.

-- The destination host the request was about, so an approver can narrow the
-- grant to it, and the time box actually granted, which may be shorter than
-- the one asked for and never longer.
alter table approval_requests
    add column destination text
        constraint approval_requests_destination_len check (destination is null or length(destination) <= 253),
    add column granted_duration text
        constraint approval_requests_granted_duration_chk check (granted_duration is null or granted_duration in ('1h', '1d', '1w'));

create table exception_grants (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    device_id    uuid not null,
    -- No foreign key, the same as approval_requests.policy_id: the record of
    -- an exception outlives the policy being deleted.
    policy_id    uuid not null,
    -- The policy's name when the grant was made, for the device's notice and
    -- for the console once the policy is renamed or gone.
    policy_name  text not null default ''
        constraint exception_grants_policy_name_len check (length(policy_name) <= 500),
    source       text not null
        constraint exception_grants_source_chk check (source in ('request', 'offline_code')),
    approval_id  uuid,
    -- The per-device sequence number of an offline code. Only its low 12
    -- bits are written into the code (exceptioncode.SeqModulus).
    code_seq     bigint,
    -- Who the grant covers on the device: the person who asked, or null for
    -- anyone on it.
    actor_user   text
        constraint exception_grants_actor_len check (actor_user is null or length(actor_user) <= 512),
    -- The destination host it is narrowed to, or null for any.
    destination  text
        constraint exception_grants_destination_len check (destination is null or length(destination) <= 253),
    duration     text not null
        constraint exception_grants_duration_chk check (duration in ('1h', '1d', '1w')),
    starts_at    timestamptz not null default now(),
    expires_at   timestamptz not null,
    created_by   uuid,
    created_at   timestamptz not null default now(),
    revoked_at   timestamptz,
    revoked_by   uuid,
    revoke_note  text
        constraint exception_grants_revoke_note_len check (revoke_note is null or length(revoke_note) <= 1000),

    constraint exception_grants_window_chk check (expires_at > starts_at),
    constraint exception_grants_request_chk check (source <> 'request' or approval_id is not null),
    constraint exception_grants_code_chk check (source <> 'offline_code' or code_seq is not null),
    unique (tenant_id, id),
    unique (tenant_id, approval_id),
    unique (tenant_id, device_id, code_seq),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);
create index exception_grants_device_idx on exception_grants (tenant_id, device_id, expires_at desc);
create index exception_grants_active_idx on exception_grants (tenant_id, expires_at)
    where revoked_at is null;

-- One random key per tenant, sealed under the deployment key, from which every
-- device's offline-code key is derived (exceptioncode.DeviceKey). Listed in
-- store/sealed.go so a KEK rotation re-seals it.
create table exception_code_keys (
    tenant_id   uuid primary key references tenants (id) on delete cascade,
    key_sealed  bytea not null,
    created_at  timestamptz not null default now()
);

-- The sequence number of each device's exceptions document. Moved on every
-- approval, decline, revocation and offline code for the device, so the agent
-- can ask "anything newer than N?" and refuse a replayed older document.
create table device_exception_state (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    device_id  uuid not null,
    seq        bigint not null default 1
        constraint device_exception_state_seq_chk check (seq >= 1),
    updated_at timestamptz not null default now(),

    primary key (tenant_id, device_id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

do $$
declare
    t text;
begin
    foreach t in array array['exception_grants', 'exception_code_keys', 'device_exception_state']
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

-- Grants are a record of who was let past which policy and until when: the
-- app may revoke one (set revoked_at), never delete it.
revoke delete on exception_grants from dlp_app;
