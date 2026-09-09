-- Event ingest. See docs/AGENT_PROTOCOL.md §3 and docs/DATA_MODEL.md §3.

create table events (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    -- Client-generated, and the reason retries are safe: the agent may resend a
    -- batch as aggressively as it likes without creating duplicate incidents.
    event_id    text not null,
    device_id   uuid not null,
    incident_id uuid,

    occurred_at timestamptz not null,
    received_at timestamptz not null default now(),

    channel   text not null,
    operation text not null,

    -- Who and what. The actor is reported by the agent; the device is not --
    -- that comes from the client certificate.
    actor_user    text,
    actor_process text,

    object_path   text,
    object_size   bigint,
    object_sha256 text,
    detected_type text,

    destination_kind   text,
    destination_detail text,

    label      text,
    confidence double precision,
    -- Aggregate detector counts only: {"aadhaar": {"count": 412, ...}}. Match
    -- offsets stay on the endpoint.
    matches    jsonb not null default '{}'::jsonb,

    verdict        text    not null,
    policy_id      uuid,
    policy_version integer,
    enforced       boolean not null default false,
    risk_score     integer not null default 0,

    agent_version text,

    -- Redacted match evidence, encrypted client-side. Present only when the
    -- tenant enabled evidence capture for the policy that fired. Never logged.
    evidence bytea,

    unique (tenant_id, event_id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade,
    foreign key (tenant_id, incident_id) references incidents (tenant_id, id) on delete set null
);

create index events_tenant_time_idx on events (tenant_id, occurred_at desc);
create index events_device_idx on events (tenant_id, device_id, occurred_at desc);
create index events_incident_idx on events (tenant_id, incident_id) where incident_id is not null;

alter table events enable row level security;
alter table events force row level security;
create policy tenant_isolation on events
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on events to dlp_app, dlp_system;

-- An event is a report of something that happened. It is not editable, and the
-- retention sweep deletes through the system role.
--
-- Two columns are the exception, and they are granted by name rather than by
-- leaving the whole row writable: correlation attaches the event to an incident
-- and records the score, and both are only known after the event row exists.
-- Everything the agent reported stays immutable.
revoke update, delete on events from dlp_app;
grant update (incident_id, risk_score) on events to dlp_app;
