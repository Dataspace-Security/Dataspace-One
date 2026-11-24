-- IT operations, consent first (Phase 8).
--
-- DSS ONE records policy events, not people. Each capability below can do
-- something to the person at a device, so each starts off for every tenant
-- and only the owner switches it on, with a fresh second factor and a reason
-- (internal/server/itops, api/capabilities.go). Who may use a capability once
-- it is on is a separate RBAC permission per act (internal/server/rbac).
--
--   1. tenant_capabilities: the switches, one row per capability that has
--      ever been touched. No row means off.
--   2. device_isolations: cutting a device off the network except for the
--      control plane and listed exceptions, until a time the device itself
--      enforces, and how it ended.
--   3. file_retrievals: the original file behind an open incident's event,
--      uploaded by the device, sealed under the deployment key, size-capped
--      and expiring.
--   4. fim_changes: quiet file-integrity monitoring, rolled up per device,
--      file, kind and day -- never one row per change.

-- 1. Switches -------------------------------------------------------------------

create table tenant_capabilities (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    capability text not null
        constraint tenant_capabilities_capability_check check (capability in (
            'device_isolation', 'file_retrieval', 'remote_connect', 'script_execution', 'fim')),
    enabled    boolean not null default false,
    -- Per-capability settings, validated in Go where the error can name the
    -- field: isolation exceptions, retrieval size cap, FIM extra paths. The
    -- remote-connect and script workstreams keep theirs here too.
    options    jsonb not null default '{}'::jsonb
        constraint tenant_capabilities_options_check
            check (jsonb_typeof(options) = 'object' and length(options::text) <= 16384),
    changed_by uuid,
    changed_at timestamptz not null default now(),

    primary key (tenant_id, capability),
    foreign key (tenant_id, changed_by) references users (tenant_id, id) on delete set null (changed_by)
);

-- 2. Isolation ------------------------------------------------------------------

create table device_isolations (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    device_id    uuid not null,
    -- pending: ordered, the device has not said it applied it.
    -- active: the device applied it.
    -- released / expired / failed: over, see release_method and last_error.
    status       text not null default 'pending'
        constraint device_isolations_status_check
            check (status in ('pending', 'active', 'released', 'expired', 'failed')),
    reason       text not null
        constraint device_isolations_reason_len check (length(reason) between 1 and 500),
    requested_by uuid,
    requested_at timestamptz not null default now(),
    -- The device enforces this on its own clock, so it never stays cut off
    -- because the server is out of reach.
    expires_at   timestamptz not null,
    -- The exceptions in force when it was ordered, as sent to the device.
    allow        jsonb not null default '[]'::jsonb
        constraint device_isolations_allow_check check (jsonb_typeof(allow) = 'array'),
    allow_dns    boolean not null default false,
    applied_at   timestamptz,
    backend      text
        constraint device_isolations_backend_len check (backend is null or length(backend) <= 40),
    released_at    timestamptz,
    released_by    uuid,
    release_reason text
        constraint device_isolations_release_reason_len check (release_reason is null or length(release_reason) <= 500),
    release_method text
        constraint device_isolations_release_method_check
            check (release_method is null or release_method in ('console', 'offline_code', 'expiry', 'uninstall')),
    -- How many offline release codes were issued; the sequence number of the
    -- next one (internal/exceptioncode).
    release_codes_issued integer not null default 0,
    last_error   text
        constraint device_isolations_error_len check (last_error is null or length(last_error) <= 1000),
    updated_at   timestamptz not null default now(),

    unique (tenant_id, id),
    constraint device_isolations_expiry_check check (expires_at > requested_at),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade,
    foreign key (tenant_id, requested_by) references users (tenant_id, id) on delete set null (requested_by),
    foreign key (tenant_id, released_by) references users (tenant_id, id) on delete set null (released_by)
);
-- One isolation in force per device.
create unique index device_isolations_open_idx
    on device_isolations (tenant_id, device_id) where status in ('pending', 'active');
create index device_isolations_device_idx on device_isolations (tenant_id, device_id, requested_at desc);

-- 3. File retrieval -------------------------------------------------------------

create table file_retrievals (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    incident_id  uuid not null,
    -- The event that named the path. events is partitioned, so this is a
    -- plain reference checked when the retrieval is requested.
    event_id     uuid not null,
    device_id    uuid not null,
    path         text not null
        constraint file_retrievals_path_len check (length(path) between 1 and 4096),
    reason       text not null
        constraint file_retrievals_reason_len check (length(reason) between 1 and 500),
    status       text not null default 'requested'
        constraint file_retrievals_status_check
            check (status in ('requested', 'uploaded', 'failed', 'expired')),
    requested_by uuid,
    requested_at timestamptz not null default now(),
    expires_at   timestamptz not null,
    max_bytes    bigint not null
        constraint file_retrievals_max_bytes_check check (max_bytes between 1 and 104857600),
    size_bytes   bigint,
    sha256       text
        constraint file_retrievals_sha256_check check (sha256 is null or sha256 ~ '^[0-9a-f]{64}$'),
    -- The file, sealed under the deployment key (pki.Sealer). Cleared when
    -- the retrieval expires; the row stays as the record that it happened.
    content_sealed bytea,
    uploaded_at  timestamptz,
    error        text
        constraint file_retrievals_error_len check (error is null or length(error) <= 1000),
    employee_notified boolean not null default false,
    command_id   uuid,
    downloads    integer not null default 0,

    unique (tenant_id, id),
    constraint file_retrievals_expiry_check check (expires_at > requested_at),
    foreign key (tenant_id, incident_id) references incidents (tenant_id, id) on delete cascade,
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade,
    foreign key (tenant_id, requested_by) references users (tenant_id, id) on delete set null (requested_by)
);
create index file_retrievals_incident_idx on file_retrievals (tenant_id, incident_id, requested_at desc);
create index file_retrievals_expiry_idx on file_retrievals (expires_at) where content_sealed is not null;

-- 4. Quiet FIM ------------------------------------------------------------------

create table fim_changes (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    device_id   uuid not null,
    day         date not null,
    path        text not null
        constraint fim_changes_path_len check (length(path) between 1 and 4096),
    kind        text not null
        constraint fim_changes_kind_check check (kind in ('changed', 'created', 'deleted')),
    category    text not null default 'custom'
        constraint fim_changes_category_len check (length(category) between 1 and 40),
    -- Cumulative for the day, as the device reports it: a re-sent report
    -- replaces rather than adds.
    count       integer not null constraint fim_changes_count_check check (count >= 1),
    suppressed_count integer not null default 0
        constraint fim_changes_suppressed_check check (suppressed_count between 0 and count),
    suppressed  text
        constraint fim_changes_suppressed_reason_check
            check (suppressed is null or suppressed in ('package_manager', 'agent_update')),
    first_at    timestamptz not null,
    last_at     timestamptz not null,
    reported_at timestamptz not null default now(),

    primary key (tenant_id, device_id, day, path, kind),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);
create index fim_changes_day_idx on fim_changes (tenant_id, day desc);

do $$
declare
    t text;
begin
    foreach t in array array['tenant_capabilities', 'device_isolations', 'file_retrievals', 'fim_changes']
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
end $$;

-- The notification kinds (internal/server/notify Kind). The check is replaced
-- whole, so it carries every kind before this one as well:
-- device.isolated (an isolation started, ended or failed) and fim.changes
-- (one per device per day with changes to watched files, digested daily).
alter table notification_preferences drop constraint notification_preferences_kind_check;
alter table notification_preferences add constraint notification_preferences_kind_check check (kind in (
    'incident.assigned', 'incident.critical', 'incident.high',
    'approval.requested', 'incident.overdue', 'rollout.halted',
    'enforcement.disabled', 'weekly.summary',
    'breakglass.activated', 'breakglass.ended',
    'agent.tamper', 'device.coverage_gap',
    'adaptive.strict_repeat',
    'device.isolated', 'fim.changes'));
