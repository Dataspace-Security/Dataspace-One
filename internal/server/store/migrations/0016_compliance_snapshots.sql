-- Point-in-time compliance status.
--
-- The Compliance Center recomputes everything on request, which is what makes
-- it honest: a remembered status is the checkbox the feature exists to avoid.
-- But it means the page can only ever answer "how are we doing now", and the
-- question a regulator actually asks is "how were you doing on 12 March".
--
-- That cannot be recomputed. The evidence a probe reads is live data with its
-- own retention: by April the events have rolled off, the devices have been
-- rebuilt, the policy has been edited twice. A snapshot is the only honest
-- answer to a question about the past, so the whole evaluation is stored rather
-- than the inputs to one.
--
-- Append-only, enforced by grant rather than by trigger -- the same mechanism as
-- incident_notes, for the same reason. A compliance record that can be rewritten
-- after the fact is worth nothing in the review it exists for, and "we were
-- compliant in March" is exactly the sentence somebody would be tempted to
-- correct later.
create table compliance_snapshots (
    id        uuid primary key,
    tenant_id uuid not null references tenants (id) on delete cascade,

    -- taken_on is the date the snapshot represents, in UTC. Unique per tenant,
    -- which is what makes the daily worker idempotent: a second replica's insert
    -- conflicts and does nothing, so no lease or lock is needed for a job whose
    -- only risk is running twice.
    taken_on   date        not null,
    taken_at   timestamptz not null default now(),
    -- created_by is null for the scheduled run and set when somebody asked for
    -- one from the console. Which of the two produced a record an auditor is
    -- reading is worth being able to answer.
    created_by uuid,

    -- The full evaluation: frameworks, controls, statuses, and the finding
    -- behind each. Stored whole so the report can be re-rendered from it
    -- without re-running anything.
    document jsonb not null
        constraint compliance_snapshots_document_is_object
            check (jsonb_typeof(document) = 'object'),

    -- The summary counts, lifted out of the document so that trending over a
    -- year does not mean parsing a year of JSON.
    controls_total     integer not null,
    controls_satisfied integer not null,
    controls_gaps      integer not null,
    controls_manual    integer not null,
    controls_unknown   integer not null,

    unique (tenant_id, id),
    unique (tenant_id, taken_on),
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null
);

alter table compliance_snapshots enable row level security;
alter table compliance_snapshots force row level security;

create policy tenant_isolation on compliance_snapshots
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

-- Insert and select only. No update, no delete: that is the append-only
-- guarantee, and it is a grant rather than a convention so that a future
-- handler cannot quietly acquire the ability.
grant select, insert on compliance_snapshots to dlp_app;
-- The scheduled worker runs across tenants and so needs the system role.
grant select, insert on compliance_snapshots to dlp_system;

-- The trend query: this tenant's history, newest first.
create index compliance_snapshots_history_idx
    on compliance_snapshots (tenant_id, taken_on desc);
