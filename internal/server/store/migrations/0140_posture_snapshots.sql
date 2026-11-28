-- posture_snapshots: one tenant's posture score, once a day.
--
-- The Overview's posture score (GET /api/v1/posture) is four equal parts of
-- 25 points -- devices protected, policies enforcing, incidents within SLA and
-- patch compliance -- each the same figure as the Overview card of that name.
-- The live score is recomputed on every request, which is what keeps it
-- honest; but "up 6 points this week" compares it with the score seven days
-- ago, and that cannot be recomputed: last week's heartbeats, bundle stages
-- and SLA clocks are gone. So the score is stored once a day, whole, and the
-- comparison reads the stored day.
--
-- The same row keeps the one daily figure the Overview's KPI sparklines need
-- and nothing else records over time: how many devices were protected out of
-- the fleet that day.
--
-- Append-only by grant, like compliance_snapshots (0016): a posture history
-- that can be rewritten after the fact says nothing about last week.
create table if not exists posture_snapshots (
    id        uuid primary key,
    tenant_id uuid not null references tenants (id) on delete cascade,

    -- The UTC date the snapshot stands for. Unique per tenant, which is what
    -- makes the hourly worker idempotent on every replica: a second insert
    -- for the day conflicts and does nothing.
    taken_on date        not null,
    taken_at timestamptz not null default now(),

    -- The score out of 100: the sum of the four parts' points.
    score integer not null
        constraint posture_snapshots_score_range check (score between 0 and 100),

    -- The four parts as the endpoint computed them ({key, points, max,
    -- numerator, denominator, measured}), kept whole so a later screen can
    -- say which part moved.
    factors jsonb not null
        constraint posture_snapshots_factors_is_array
            check (jsonb_typeof(factors) = 'array'),

    -- Lifted out of the factors for the sparkline: devices protected of the
    -- enrolled fleet on that day.
    devices_protected integer not null default 0
        constraint posture_snapshots_protected_nonneg check (devices_protected >= 0),
    devices_fleet     integer not null default 0
        constraint posture_snapshots_fleet_nonneg check (devices_fleet >= 0),

    unique (tenant_id, id),
    unique (tenant_id, taken_on)
);

alter table posture_snapshots enable row level security;
alter table posture_snapshots force row level security;

drop policy if exists tenant_isolation on posture_snapshots;
create policy tenant_isolation on posture_snapshots
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

-- Select and insert only: no update, no delete (see the header).
grant select, insert on posture_snapshots to dlp_app;
-- The daily worker lists tenants across the deployment.
grant select, insert on posture_snapshots to dlp_system;

-- The read pattern: this tenant's recent days, newest first.
create index if not exists posture_snapshots_history_idx
    on posture_snapshots (tenant_id, taken_on desc);
