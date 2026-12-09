-- PRD 20: event streaming beyond SIEM forwarding. Events, incident changes
-- and audit entries are appended to one outbox per workspace; a consumer
-- reads it after its own cursor, either pulling (Server-Sent Events or a
-- JSON page, acknowledging what it has processed) or having the server push
-- signed batches to its HTTPS endpoint. Delivery is at least once: the
-- cursor moves only on an acknowledgement or a 2xx, so anything not
-- confirmed is sent again.
--
-- Ordering without losing rows. A row's position is (xid, seq): the id of
-- the transaction that wrote it, then an identity. A reader only reads rows
-- whose transaction is older than the oldest one still running
-- (pg_snapshot_xmin(pg_current_snapshot())), so every transaction before the
-- cursor has committed or rolled back and none can still appear behind it.
-- A timestamp or a sequence alone would skip a row whose transaction
-- committed after a later one had been read. The price is latency, not
-- loss: a long-running transaction anywhere holds the stream back until it
-- ends.
--
-- The outbox is filled by statement-level triggers with transition tables
-- (one insert per batch, not per row), and only for workspaces that have an
-- enabled consumer, so a workspace that streams nothing pays one EXISTS per
-- batch. Incident updates are streamed only when status, severity or
-- assignee changed -- not on every event folded into an open incident.
-- Rows are kept for seven days (store.StreamRetention); a consumer that
-- falls further behind than that misses the oldest.

create table stream_consumers (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    id            uuid not null,
    name          text not null check (name ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    kinds         text[] not null check (cardinality(kinds) >= 1 and kinds <@ array['event', 'incident', 'audit']::text[]),
    mode          text not null check (mode in ('pull', 'push')),
    push_url      text not null default '' check (char_length(push_url) <= 500),
    secret_sealed bytea,
    enabled       boolean not null default true,
    cursor_xid    xid8 not null default '0',
    cursor_seq    bigint not null default 0,
    delivered     bigint not null default 0,
    last_ok_at    timestamptz,
    last_error    text not null default '' check (char_length(last_error) <= 500),
    last_error_at timestamptz,
    failures      integer not null default 0,
    next_push_at  timestamptz,
    created_by    uuid,
    created_at    timestamptz not null default now(),
    primary key (tenant_id, id),
    unique (tenant_id, name),
    constraint stream_push_url check (mode <> 'push' or push_url ~ '^https://')
);

alter table stream_consumers enable row level security;
alter table stream_consumers force row level security;
create policy tenant_isolation on stream_consumers
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on stream_consumers to dlp_app, dlp_system;

create table stream_outbox (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    xid        xid8 not null default pg_current_xact_id(),
    seq        bigint generated always as identity,
    kind       text not null check (kind in ('event', 'incident', 'audit')),
    ref_id     uuid not null,
    payload    jsonb not null,
    created_at timestamptz not null default now(),
    primary key (tenant_id, xid, seq)
);
create index stream_outbox_age_idx on stream_outbox (created_at);

alter table stream_outbox enable row level security;
alter table stream_outbox force row level security;
create policy tenant_isolation on stream_outbox
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert on stream_outbox to dlp_app, dlp_system;
grant delete on stream_outbox to dlp_system;

create or replace function stream_outbox_events() returns trigger
language plpgsql
set search_path = public
as $$
begin
    insert into stream_outbox (tenant_id, kind, ref_id, payload)
    select n.tenant_id, 'event', n.id, jsonb_strip_nulls(jsonb_build_object(
        'id', n.id, 'event_id', n.event_id, 'device_id', n.device_id,
        'incident_id', n.incident_id, 'occurred_at', n.occurred_at,
        'received_at', n.received_at, 'channel', n.channel, 'operation', n.operation,
        'verdict', n.verdict, 'label', n.label, 'severity', n.severity,
        'correlation_id', n.correlation_id, 'actor_user', n.actor_user,
        'destination_kind', n.destination_kind))
    from new_rows n
    where exists (select 1 from stream_consumers c
                  where c.tenant_id = n.tenant_id and c.enabled and 'event' = any (c.kinds));
    return null;
end
$$;

create trigger stream_outbox_events
    after insert on events
    referencing new table as new_rows
    for each statement execute function stream_outbox_events();

create or replace function stream_outbox_incidents_insert() returns trigger
language plpgsql
set search_path = public
as $$
begin
    insert into stream_outbox (tenant_id, kind, ref_id, payload)
    select n.tenant_id, 'incident', n.id, jsonb_strip_nulls(jsonb_build_object(
        'id', n.id, 'change', 'created', 'status', n.status, 'severity', n.severity,
        'risk_score', n.risk_score, 'channel', n.channel, 'device_id', n.device_id,
        'user_ref', n.user_ref, 'policy_id', n.policy_id, 'assigned_to', n.assigned_to,
        'first_seen', n.first_seen, 'last_seen', n.last_seen, 'event_count', n.event_count))
    from new_rows n
    where exists (select 1 from stream_consumers c
                  where c.tenant_id = n.tenant_id and c.enabled and 'incident' = any (c.kinds));
    return null;
end
$$;

create or replace function stream_outbox_incidents_update() returns trigger
language plpgsql
set search_path = public
as $$
begin
    insert into stream_outbox (tenant_id, kind, ref_id, payload)
    select n.tenant_id, 'incident', n.id, jsonb_strip_nulls(jsonb_build_object(
        'id', n.id, 'change', 'updated', 'status', n.status, 'previous_status', o.status,
        'severity', n.severity, 'risk_score', n.risk_score, 'channel', n.channel,
        'device_id', n.device_id, 'user_ref', n.user_ref, 'policy_id', n.policy_id,
        'assigned_to', n.assigned_to, 'resolution', n.resolution,
        'last_seen', n.last_seen, 'event_count', n.event_count))
    from new_rows n
    join old_rows o on o.tenant_id = n.tenant_id and o.id = n.id
    where (n.status is distinct from o.status
           or n.severity is distinct from o.severity
           or n.assigned_to is distinct from o.assigned_to)
      and exists (select 1 from stream_consumers c
                  where c.tenant_id = n.tenant_id and c.enabled and 'incident' = any (c.kinds));
    return null;
end
$$;

create trigger stream_outbox_incidents_insert
    after insert on incidents
    referencing new table as new_rows
    for each statement execute function stream_outbox_incidents_insert();

create trigger stream_outbox_incidents_update
    after update on incidents
    referencing old table as old_rows new table as new_rows
    for each statement execute function stream_outbox_incidents_update();

create or replace function stream_outbox_audit() returns trigger
language plpgsql
set search_path = public
as $$
begin
    insert into stream_outbox (tenant_id, kind, ref_id, payload)
    select n.tenant_id, 'audit', n.id, jsonb_build_object(
        'id', n.id, 'seq', n.seq, 'occurred_at', n.occurred_at,
        'actor_id', n.actor_id, 'actor_email', n.actor_email, 'action', n.action,
        'target_type', n.target_type, 'target_id', n.target_id,
        'detail', n.detail::jsonb)
    from new_rows n
    where exists (select 1 from stream_consumers c
                  where c.tenant_id = n.tenant_id and c.enabled and 'audit' = any (c.kinds));
    return null;
end
$$;

create trigger stream_outbox_audit
    after insert on audit_log
    referencing new table as new_rows
    for each statement execute function stream_outbox_audit();
