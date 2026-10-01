-- The public status page and the in-product "What changed" panel.
--
-- # Why the status tables are not tenant-scoped
--
-- docs/features/13-production-readiness-operations.md listed "a status page"
-- under SLA and incident communication as a known gap. A status page reports
-- on the installation -- is the console up, is the database answering, is the
-- bundle signer loaded -- and those are facts about the deployment, not about
-- any tenant in it. The page is served without sign-in, which means it must
-- not need a tenant to answer; and an incident written by the operator ("event
-- writes delayed") is a message to every tenant at once. So, like `deployment`
-- and `deployment_key`, there is no tenant_id here and no row-level security.
-- The app role may read; only the system role writes, which is what the
-- sampling tick and the operator's write endpoint run as.
--
-- # Samples, not a log of transitions
--
-- status_samples holds one row per component per sampling minute, written
-- every five minutes by the maintenance tick and kept ninety days -- the
-- window the page draws. A row per sample rather than a row per state change,
-- because "no row" then means something: a day with no samples is a day the
-- tick did not run, and the page shows it as unknown rather than as green.
-- A transition log cannot tell those two apart.
create table status_samples (
    -- Truncated to the minute by the writer, which is what makes the primary
    -- key an idempotent write: two replicas sampling the same minute agree
    -- rather than duplicate.
    minute    timestamptz not null,
    component text        not null,
    status    text        not null
        constraint status_samples_status_check check (status in ('ok', 'degraded', 'outage')),
    primary key (component, minute)
);
-- The history query reads one component's last ninety days; the prune reads
-- everything older. Both are served by the primary key's order.

grant select on status_samples to dlp_app;
grant select, insert, update, delete on status_samples to dlp_system;

-- # Incidents are written by people
--
-- The components above are probed. An incident is not: it is an operator's
-- own account of what is wrong, what was found, and when it was over, posted
-- for every tenant to read. Platform-level rather than tenant-level, so the
-- write endpoint is guarded by a deployment flag (-status-admin-token) rather
-- than a console role -- there is no tenant principal that should be able to
-- declare an outage for everyone else.
create table status_incidents (
    id         uuid primary key,
    title      text not null,
    -- A static label for the deployment's region. One deployment serves one
    -- region, so this is informational: it is what the page prints next to
    -- the date, matching what an operator running several deployments
    -- expects to see on each one's page.
    region     text not null default '',
    state      text not null
        constraint status_incidents_state_check
            check (state in ('investigating', 'identified', 'monitoring', 'resolved')),
    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);
create index status_incidents_created_idx on status_incidents (created_at desc);

-- Each update is a timestamped line in the incident's timeline, carrying the
-- state it moved the incident to. The incident row's own state is the latest
-- update's, denormalised so the list can be read without a join.
create table status_updates (
    id          uuid primary key,
    incident_id uuid not null references status_incidents (id) on delete cascade,
    state       text not null
        constraint status_updates_state_check
            check (state in ('investigating', 'identified', 'monitoring', 'resolved')),
    body        text not null,
    created_at  timestamptz not null default now()
);
create index status_updates_incident_idx on status_updates (incident_id, created_at desc);

grant select on status_incidents, status_updates to dlp_app;
grant select, insert, update, delete on status_incidents, status_updates to dlp_system;

-- # The "What changed" marker
--
-- The release notes themselves are a file embedded in the binary
-- (docs/RELEASES.md): they describe this build, so they ship with it. What the
-- database holds is only which version each person has read up to, so the
-- unread dot on the sidebar's version link means what it says. Per user, not
-- per tenant: whether a colleague has read the notes says nothing about
-- whether you have. Null until the first "mark all read".
alter table users add column if not exists last_seen_release text;
