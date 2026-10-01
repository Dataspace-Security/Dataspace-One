-- Generic outbound webhooks: a tenant subscribes an https endpoint to the
-- handful of things that happen in this product that somebody outside it
-- wants to know about at once (an incident opened, an approval waiting, a
-- rollout halted, enforcement switched off), and the control plane POSTs a
-- signed JSON notice to it.
--
-- Distinct from siem_destinations on purpose. The SIEM feed is a cursor over
-- the event stream -- every event, in order, with a lag -- and its consumer is
-- a collector. A webhook is one notice per thing that happened, delivered as
-- soon as it happens, and its consumer is a chat room, a SOAR, or a script a
-- bank wrote in an afternoon. Folding the second into the first would have
-- given every webhook receiver the whole event stream and asked it to find
-- the five lines it cared about.
--
-- Two tables: the endpoint (where, what, and the sealed signing secret) and
-- one row per delivery, because the delivery is the thing an operator
-- debugs. "Did the 503 at 14:02 get retried, and when?" has to be answerable
-- from the console, and a counter on the endpoint cannot answer it.

create table webhook_endpoints (
    id        uuid primary key,
    tenant_id uuid not null references tenants (id) on delete cascade,
    url       text not null,

    -- The HMAC key, held under the deployment KEK the same way
    -- siem_destinations.secret_sealed is (and listed with it in
    -- store/sealed.go, so a rekey carries it across). Never read back by the
    -- console: it is shown exactly once, when it is minted.
    secret_sealed bytea not null,
    -- Rotation keeps the outgoing key for a grace window, so a receiver that
    -- has not yet been updated keeps verifying. Both null outside a window.
    previous_secret_sealed bytea,
    previous_valid_until   timestamptz,

    -- Which notices this endpoint gets. A closed vocabulary enforced in code
    -- (internal/server/webhooks), the same choice approval_requests.status
    -- and device_commands.kind made: adding one is a code change, not a
    -- migration.
    events text[] not null,

    -- enabled is the operator's own pause. failing is the delivery worker's
    -- verdict after consecutive_failures crosses its threshold: still
    -- enabled, still attempted, but flagged in the console so an endpoint
    -- that has been returning 503 for an hour is not shown as healthy
    -- because its last success was yesterday.
    enabled              boolean not null default true,
    failing              boolean not null default false,
    consecutive_failures integer not null default 0,

    last_delivery_at timestamptz,
    last_status      integer,

    created_by uuid,
    created_at timestamptz not null default now(),

    unique (tenant_id, id),
    -- set null names its column: see 0018_composite_set_null.sql.
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by)
);
create index webhook_endpoints_tenant_idx on webhook_endpoints (tenant_id, created_at);

alter table webhook_endpoints enable row level security;
alter table webhook_endpoints force row level security;

create policy tenant_isolation on webhook_endpoints
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on webhook_endpoints to dlp_app, dlp_system;

create table webhook_deliveries (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    endpoint_id uuid not null,
    event       text not null,

    -- The body as sent, minus nothing. Built at enqueue time from ids, names
    -- and a console link only -- never a file name, a matched value or
    -- evidence, the same rule the SIEM forwarder's CEF mapping keeps -- so a
    -- row an operator reads in the console is safe to read.
    payload jsonb not null,

    -- attempt counts tries made. status is the receiver's HTTP status for the
    -- last try, null when the connection itself failed (error says why).
    attempt     integer not null default 0,
    status      integer,
    error       text,
    duration_ms integer,

    -- The scheduler's whole state. Null delivered_at and non-null
    -- next_attempt_at is "due at that time"; null both is parked (or skipped
    -- because the endpoint was paused), and the console's Retry button sets
    -- next_attempt_at again. Claiming a row for an attempt pushes
    -- next_attempt_at forward by a lease, so a worker that dies mid-POST
    -- leaves a row another replica picks up after the lease rather than one
    -- that is stuck forever or sent twice at once.
    next_attempt_at timestamptz,
    delivered_at    timestamptz,

    created_at timestamptz not null default now(),

    unique (tenant_id, id),
    foreign key (tenant_id, endpoint_id) references webhook_endpoints (tenant_id, id) on delete cascade
);
-- The worker's poll: everything due, oldest first, across all tenants.
create index webhook_deliveries_due_idx
    on webhook_deliveries (next_attempt_at)
    where delivered_at is null and next_attempt_at is not null;
-- The console's "Recent deliveries" table, newest first.
create index webhook_deliveries_recent_idx on webhook_deliveries (tenant_id, created_at desc);

alter table webhook_deliveries enable row level security;
alter table webhook_deliveries force row level security;

create policy tenant_isolation on webhook_deliveries
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on webhook_deliveries to dlp_app, dlp_system;
