-- SIEM destinations.
--
-- The first thing in the product that sends data outward, so two columns are
-- doing security work: url is tenant-supplied input that our servers connect to
-- (see internal/server/siem/guard.go), and secret_sealed is a webhook signing
-- key held under the same KEK as the tenant's CA keys.

create table siem_destinations (
    id        uuid primary key,
    tenant_id uuid not null references tenants (id) on delete cascade,
    name      text not null
        constraint siem_destinations_name_check check (name ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    kind      text not null
        constraint siem_destinations_kind_check
            check (kind in ('syslog_tcp', 'syslog_tls', 'webhook')),
    url       text not null,
    -- Sealed HMAC key for webhook deliveries. Null for syslog.
    secret_sealed bytea,
    -- Events below this risk score are not forwarded. A SOC that receives every
    -- allowed file read stops reading the feed, and the alerts that matter go
    -- with it, so the default is not zero.
    min_risk  integer not null default 40,
    enabled   boolean not null default true,

    -- Delivery cursor. Ordered on (received_at, id) because events carry no
    -- monotonic sequence; see the forwarder for what that costs.
    cursor_at timestamptz not null default now(),
    cursor_id uuid,

    -- Delivery lease. Exactly one replica drains a destination at a time.
    --
    -- Without this, two control-plane replicas each read from the same cursor,
    -- each send the batch, and each advance past the other -- so every event is
    -- delivered twice and the feed's volume doubles for no reason. A lease is
    -- used rather than an advisory lock because the critical section contains a
    -- network write to someone else's collector, and holding a database
    -- connection open across that is how a hung collector takes out the pool.
    --
    -- The lease expires on its own, so a replica that dies mid-drain releases it
    -- without anything having to notice.
    leased_until timestamptz,
    leased_by    text,

    -- Health, for the console. A destination that stopped accepting is as
    -- interesting as one that was never configured.
    last_ok_at    timestamptz,
    last_error    text,
    last_error_at timestamptz,
    sent_total    bigint not null default 0,

    created_at timestamptz not null default now(),
    created_by uuid,

    unique (tenant_id, id),
    unique (tenant_id, name),
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null
);

alter table siem_destinations enable row level security;
alter table siem_destinations force row level security;

create policy tenant_isolation on siem_destinations
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on siem_destinations to dlp_app, dlp_system;

-- The forwarder reads events in (received_at, id) order per tenant.
create index events_forward_idx on events (tenant_id, received_at, id);
