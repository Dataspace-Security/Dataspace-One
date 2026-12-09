-- Cloud and database connectors (PRD 2.7 Cloud/SaaS DLP, PRD 1.1 discovery
-- connectors): Microsoft 365 (OneDrive, SharePoint), Google Drive, Dropbox
-- Business, Box, and sampled database tables. internal/server/connectors
-- reads them on a schedule; the findings go into discovery_findings beside
-- the endpoint scan's, with source = 'connector'.
--
-- This is after-the-fact control, not inline: a file is inspected some time
-- after it was written or shared, and a remediation (removing a public link,
-- say) happens after anyone holding the link may already have used it.

create table cloud_connectors (
    id        uuid primary key,
    tenant_id uuid not null references tenants (id) on delete cascade,
    kind      text not null
        constraint cloud_connectors_kind_check
            check (kind in ('m365', 'google', 'dropbox', 'box', 'postgres', 'mysql', 'sqlserver')),
    name      text not null
        constraint cloud_connectors_name_check check (length(name) between 1 and 80),
    -- Non-secret settings (directory id, client id, scope, internal domains,
    -- label mapping, auto actions). Validated by connectors.Config.
    config    jsonb not null default '{}',
    -- The sealed credential: client secret, service account key, refresh
    -- token, Box app config or database password. Never returned by the API.
    secret_sealed bytea not null,

    enabled   boolean not null default true,
    -- The remediate switch. Off (monitor only) by default: with it off the
    -- connector never writes to the provider, neither from the schedule nor
    -- from the console. Every write it does make is audited.
    remediate boolean not null default false,

    interval_minutes integer not null default 360
        constraint cloud_connectors_interval_check check (interval_minutes between 15 and 10080),
    -- A finding not modified for this many days is reported as stale.
    stale_days integer not null default 365
        constraint cloud_connectors_stale_check check (stale_days between 30 and 3650),

    -- The provider's own change cursors (Graph delta links, Drive page
    -- tokens, Box stream positions), keyed per drive or user. Empty means
    -- the next sync is a full listing.
    cursor jsonb not null default '{}',

    -- Scheduling. next_run_at is when the worker should next sync;
    -- backoff_until is the provider's Retry-After or our own backoff after a
    -- failure, whichever is later. The lease is what keeps two replicas from
    -- syncing one connector at once: a sync holds the provider's rate limit
    -- and writes findings, and doing either twice is waste at best.
    next_run_at   timestamptz not null default now(),
    backoff_until timestamptz,
    leased_by     text,
    leased_until  timestamptz,

    -- Health, for the console.
    health text not null default 'pending'
        constraint cloud_connectors_health_check
            check (health in ('pending', 'ok', 'degraded', 'failing')),
    last_sync_at         timestamptz,
    last_success_at      timestamptz,
    last_error           text,
    consecutive_failures integer not null default 0,
    items_seen      bigint not null default 0,
    items_inspected bigint not null default 0,
    item_errors     integer not null default 0,

    created_at timestamptz not null default now(),
    created_by uuid,

    unique (tenant_id, id),
    unique (tenant_id, name),
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by)
);

create index cloud_connectors_due_idx on cloud_connectors (next_run_at) where enabled;

alter table cloud_connectors enable row level security;
alter table cloud_connectors force row level security;

create policy tenant_isolation on cloud_connectors
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on cloud_connectors to dlp_app, dlp_system;

-- Findings from a connector live in discovery_findings, so the data map,
-- the inventory and compliance probes count them with the endpoint scan's.
-- A row is either a device's (device_id) or a connector's (connector_id and
-- item_ref, the provider's id for the item), never both.
alter table discovery_findings
    alter column device_id drop not null,
    add column source       text not null default 'endpoint',
    add column connector_id uuid,
    add column item_ref     text,
    -- Who owns the item, from the provider's metadata (an email address
    -- where the provider gives one).
    add column owner        text not null default '',
    -- The widest sharing found: '' (unknown or not applicable), private,
    -- internal, external or public.
    add column exposure     text not null default '',
    -- The sharing behind exposure: [{kind, scope, role, who}]. Who is an
    -- email address or domain, never a link's URL (a public link's URL is
    -- the credential).
    add column sharing      jsonb not null default '[]',
    -- SHA-256 of the content when it was read whole, for duplicate
    -- detection; '' when it was not.
    add column content_hash text not null default '',
    -- The provider's own version tag (cTag, md5Checksum, content_hash, sha1):
    -- an unchanged version is not downloaded again.
    add column version      text not null default '',
    add column web_url      text not null default '',
    add constraint discovery_findings_source_check
        check (source in ('endpoint', 'connector')),
    add constraint discovery_findings_exposure_check
        check (exposure in ('', 'private', 'internal', 'external', 'public')),
    add constraint discovery_findings_one_origin check (
        (source = 'endpoint' and device_id is not null and connector_id is null)
        or (source = 'connector' and connector_id is not null and device_id is null and item_ref is not null)),
    add constraint discovery_findings_connector_fkey
        foreign key (tenant_id, connector_id) references cloud_connectors (tenant_id, id) on delete cascade;

create unique index discovery_findings_connector_item
    on discovery_findings (tenant_id, connector_id, item_ref) where connector_id is not null;
create index discovery_findings_content_hash
    on discovery_findings (tenant_id, content_hash) where content_hash <> '';

-- What a connector did to a provider: every remediation, automatic or from
-- the console, whether it worked. The audit log has the same rows; this is
-- the per-connector history the console shows beside the finding.
create table connector_actions (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    connector_id uuid not null,
    -- Not a foreign key: the finding may be retired by a later sync and the
    -- history should outlive it.
    finding_id   uuid,
    item_ref     text not null,
    path         text not null,
    action       text not null
        constraint connector_actions_action_check
            check (action in ('remove_public_link', 'restrict_external', 'apply_label', 'notify_owner')),
    status       text not null
        constraint connector_actions_status_check check (status in ('done', 'failed', 'unsupported')),
    detail       text not null default '',
    -- automatic (the schedule's auto actions) or console.
    origin       text not null
        constraint connector_actions_origin_check check (origin in ('automatic', 'console')),
    requested_by uuid,
    created_at   timestamptz not null default now(),

    unique (tenant_id, id),
    foreign key (tenant_id, connector_id) references cloud_connectors (tenant_id, id) on delete cascade,
    foreign key (tenant_id, requested_by) references users (tenant_id, id) on delete set null (requested_by)
);

create index connector_actions_connector_idx on connector_actions (tenant_id, connector_id, created_at desc);

alter table connector_actions enable row level security;
alter table connector_actions force row level security;

create policy tenant_isolation on connector_actions
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on connector_actions to dlp_app, dlp_system;
