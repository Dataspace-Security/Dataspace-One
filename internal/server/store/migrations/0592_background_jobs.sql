-- A general background job queue with leases, priorities and per-tenant
-- fairness (PRD 24), and the consented support bundles it builds (PRD 46).
--
-- # Why a table and not a goroutine
--
-- A goroutine dies with its replica and nobody hears about it. A row here
-- outlives the replica: the job carries a lease (leased_until, leased_by), a
-- worker that dies mid-job simply stops extending it, and another replica
-- takes the job when the lease lapses. Attempts are counted; a job that keeps
-- failing stops at max_attempts in state 'dead' -- a dead-letter row an
-- operator can see, rather than a retry loop nobody can.
--
-- # Fairness
--
-- Claiming orders by priority, then by each tenant's position in its own
-- queue (internal/server/store/jobs.go), and takes at most a few jobs per
-- tenant per claim. One tenant enqueuing ten thousand jobs therefore delays
-- other tenants by one claim round, not by ten thousand jobs.
create table background_jobs (
    id            uuid        primary key,
    tenant_id     uuid        not null references tenants (id) on delete cascade,
    kind          text        not null check (kind ~ '^[a-z][a-z0-9_.]{1,63}$'),
    -- Higher runs first: 0 background, 50 normal, 100 someone is waiting.
    priority      smallint    not null default 50 check (priority between 0 and 100),
    payload       jsonb       not null default '{}',
    state         text        not null default 'queued'
        check (state in ('queued', 'running', 'succeeded', 'dead')),
    attempts      integer     not null default 0,
    max_attempts  integer     not null default 5 check (max_attempts between 1 and 50),
    run_at        timestamptz not null default now(),
    leased_until  timestamptz,
    leased_by     text        not null default '',
    last_error    text        not null default '',
    result        jsonb,
    created_at    timestamptz not null default now(),
    finished_at   timestamptz,

    unique (tenant_id, id)
);
create index background_jobs_due on background_jobs (state, priority desc, run_at)
    where state in ('queued', 'running');
create index background_jobs_tenant on background_jobs (tenant_id, created_at desc);

alter table background_jobs enable row level security;
alter table background_jobs force row level security;
create policy tenant_isolation on background_jobs
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on background_jobs to dlp_app, dlp_system;

-- Support bundles (PRD 46): a diagnostic archive an owner chooses to produce
-- for the vendor's support team. Every row records who consented, when, and
-- to which sections; the archive itself is redacted before it is stored and
-- expires after seven days.
create table support_bundles (
    id            uuid        primary key,
    tenant_id     uuid        not null references tenants (id) on delete cascade,
    job_id        uuid,
    state         text        not null default 'pending'
        check (state in ('pending', 'ready', 'failed')),
    -- The sections the owner agreed to include, e.g. {config,versions,health}.
    sections      text[]      not null,
    consented_by  uuid        not null,
    consent_email text        not null,
    consent_text  text        not null,
    consented_at  timestamptz not null default now(),
    reason        text        not null default '',
    archive       bytea,
    size_bytes    bigint      not null default 0,
    sha256        text        not null default '',
    redactions    integer     not null default 0,
    error         text        not null default '',
    downloads     integer     not null default 0,
    created_at    timestamptz not null default now(),
    ready_at      timestamptz,
    expires_at    timestamptz not null default now() + interval '7 days'
);
create index support_bundles_tenant on support_bundles (tenant_id, created_at desc);

alter table support_bundles enable row level security;
alter table support_bundles force row level security;
create policy tenant_isolation on support_bundles
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on support_bundles to dlp_app, dlp_system;
