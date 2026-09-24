-- Ticketing destinations.
--
-- A generic, signed outbound webhook a tenant points at whatever turns a
-- ticket into a Jira issue or a ServiceNow record on their side -- Jira's own
-- automation webhook trigger, a ServiceNow Flow Designer inbound webhook, or
-- middleware (Zapier, Tines, n8n) in front of either. This product does not
-- speak either vendor's REST API directly: doing that against a service this
-- codebase cannot run a real account against during development is exactly
-- the half-support docs/features/11-platform-deployment.md's KMS-backend
-- entry already declines for the same reason. The webhook is the one shape
-- every "ticketing system" already exposes and this codebase can actually
-- test end to end.
--
-- Modelled on siem_destinations (0012_siem.sql) for the signing/SSRF
-- reasoning, deliberately without its cursor/lease columns: SIEM forwarding
-- is a continuous background drain across every event, and this is a single
-- on-demand action an analyst triggers per incident, not a stream.

create table ticketing_destinations (
    id        uuid primary key,
    tenant_id uuid not null references tenants (id) on delete cascade,
    name      text not null
        constraint ticketing_destinations_name_check check (name ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    url       text not null,
    -- Sealed HMAC key for the webhook delivery, same as siem_destinations'
    -- own secret_sealed: signed under the tenant's KEK, never readable back.
    secret_sealed bytea,
    enabled   boolean not null default true,

    -- Health, for the console -- the same fields siem_destinations already
    -- uses for the same reason: a destination that stopped accepting tickets
    -- is as interesting as one that was never configured.
    last_ok_at      timestamptz,
    last_error      text,
    last_error_at   timestamptz,
    tickets_created bigint not null default 0,

    created_at timestamptz not null default now(),
    created_by uuid,

    unique (tenant_id, name),
    -- The column list matters: a composite `on delete set null` with no list
    -- nulls every column of the key, tenant_id included, which then fails
    -- tenant_id's own not-null constraint the moment a user who created a
    -- destination is deleted -- 0018_composite_set_null.sql's own header
    -- has the full story of that defect, found the hard way in every other
    -- table carrying this same shape before this one existed.
    foreign key (tenant_id, created_by) references users (tenant_id, id)
        on delete set null (created_by)
);

alter table ticketing_destinations enable row level security;
alter table ticketing_destinations force row level security;

create policy tenant_isolation on ticketing_destinations
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on ticketing_destinations to dlp_app, dlp_system;
