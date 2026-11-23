-- Risk-adaptive DLP: time-boxed, scoped tightening derived from policy
-- decisions that have already happened.
--
-- Nothing here collects new data. The watchlist only changes the verdict a
-- device applies on a watched group for a window; the stricter-on-repeat
-- rule counts justify events already sitting in events (justification,
-- justification_declined, verdict, policy_id, actor_user are all recorded
-- today) and turns the Nth one within 24 hours into a 24-hour block of that
-- rule for that user. Both ride the signed bundle: compilation injects them
-- as time-boxed overrides (policy.Override), so the endpoint enforces
-- exactly what the control plane decided and nothing it did not decide.
--
-- Both capabilities are off by default: adaptive_settings has no row until
-- an owner turns one on, and no row means both off and a threshold of three.

-- One row per tenant, absent until configured; no row means the defaults
-- (both switches off), the same shape coverage_settings already gives.
create table adaptive_settings (
    tenant_id             uuid primary key references tenants (id) on delete cascade,
    watchlist_enabled     boolean not null default false,
    strict_repeat_enabled boolean not null default false,
    strict_repeat_threshold integer not null default 3
        constraint adaptive_settings_threshold_check
            check (strict_repeat_threshold between 1 and 20),
    updated_by uuid,
    updated_at timestamptz not null default now()
);

alter table adaptive_settings enable row level security;
alter table adaptive_settings force row level security;

create policy tenant_isolation on adaptive_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on adaptive_settings to dlp_app, dlp_system;

-- A watched device group and the rules it is held under while the watch
-- lasts. rules is [{policy_id, verdict}]: each entry must name a verdict
-- stricter than the policy's own (checked at write time in the API), and the
-- override only ever replaces the verdict -- never evidence capture, so a
-- watch collects nothing the underlying policy did not already collect.
--
-- label is the admin's own name for the watch ("Notice period"), about the
-- group, never about a person.
--
-- until_at is the whole story: there is no renewal, no extension. A watch
-- that outlived its window is compiled out, and the override the last bundle
-- shipped carries its own expiry, so a device that never sees a newer bundle
-- lapses it on its own. revoked_at beats until_at when it is set.
create table adaptive_watchlist (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    device_group_id uuid not null,
    label           text not null default ''
        constraint adaptive_watchlist_label_len check (length(label) <= 120),
    rules           jsonb not null default '[]'
        constraint adaptive_watchlist_rules_check check (jsonb_typeof(rules) = 'array'),
    until_at        timestamptz not null,
    created_by      uuid,
    created_at      timestamptz not null default now(),
    revoked_by      uuid,
    revoked_at      timestamptz,

    unique (tenant_id, id),
    foreign key (tenant_id, device_group_id)
        references device_groups (tenant_id, id) on delete cascade
);

create index adaptive_watchlist_live_idx on adaptive_watchlist (tenant_id, until_at)
    where revoked_at is null;

alter table adaptive_watchlist enable row level security;
alter table adaptive_watchlist force row level security;

create policy tenant_isolation on adaptive_watchlist
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on adaptive_watchlist to dlp_app, dlp_system;

-- One 24-hour block of one rule for one user, opened when that user's
-- justified overrides of the rule within the trailing 24 hours reached the
-- tenant's threshold. Unique per (tenant, policy, user) so a second trigger
-- for the same pair reopens the row instead of stacking blocks; a row is
-- only reopened once its previous block has ended (expires_at), and the
-- count that reopens it starts from that end, so the overrides that opened
-- one block never open the next.
--
-- actor_user is copied from events.actor_user exactly as the endpoint
-- reported it: the override has to name the user the endpoint will see, and
-- this is the reference already recorded, nothing new. Rows are pruned a
-- week after they end.
--
-- "Lift now" ends a block early: expires_at moves to the moment it was
-- lifted, and lifted_at / lifted_by say who did it.
create table adaptive_escalations (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    policy_id     uuid not null,
    actor_user    text not null,
    -- How many justified overrides the 24-hour window held when the row
    -- opened (or reopened), so the console can say "3 of 3".
    trigger_count integer not null default 0,
    created_at    timestamptz not null default now(),
    expires_at    timestamptz not null,
    lifted_at     timestamptz,
    lifted_by     uuid,

    unique (tenant_id, id),
    unique (tenant_id, policy_id, actor_user)
);

create index adaptive_escalations_expires_idx on adaptive_escalations (tenant_id, expires_at);

alter table adaptive_escalations enable row level security;
alter table adaptive_escalations force row level security;

create policy tenant_isolation on adaptive_escalations
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on adaptive_escalations to dlp_app, dlp_system;

-- The count the stricter-on-repeat rule reads: justified overrides of one
-- rule by one user. The trailing window is a query condition, not an index
-- condition, so the index keys on the columns that make the set small and
-- leaves the 24-hour filter to occurred_at.
--
-- Partial, for the same reason the index 0093 built for the impact gate is
-- partial: the count is only ever over justified overrides, and those are
-- the rare events.
create index events_justified_overrides_idx on events (tenant_id, occurred_at, policy_id, actor_user)
    where verdict = 'justify'
      and justification is not null
      and justification <> ''
      and not justification_declined;

-- The notification kind (internal/server/notify Kind). The preference check
-- lists the same vocabulary as the Go catalogue. 0097 (agent.tamper) and 0098
-- (device.coverage_gap) were written in parallel and each replaced the check
-- with its own list, so whichever ran last dropped the other's kind; this
-- list carries both.
alter table notification_preferences drop constraint notification_preferences_kind_check;
alter table notification_preferences add constraint notification_preferences_kind_check check (kind in (
    'incident.assigned', 'incident.critical', 'incident.high',
    'approval.requested', 'incident.overdue', 'rollout.halted',
    'enforcement.disabled', 'weekly.summary',
    'breakglass.activated', 'breakglass.ended',
    'agent.tamper', 'device.coverage_gap',
    'adaptive.strict_repeat'));
