-- Notifications: what reaches a person, where, and how often -- and what
-- reaches a channel the whole workspace shares.
--
-- Until now every notice this product sent was wired to one recipient by
-- one piece of code: the escalation sweep emails an incident's assignee
-- (internal/server/maintenance/escalation.go) and the tenant's configured
-- escalation contacts (0046_escalation_contacts.sql), and nothing else
-- notifies anyone at all. A critical incident opened at 2am reached nobody
-- until somebody opened the console. There was also no way for a person to
-- say "not at night" or "once a day is enough", and no in-console record of
-- what they had been told.
--
-- Four tables, one concern each:
--
--   notification_preferences  per person, per event kind: which channel,
--                             how often.
--   notification_quiet_hours  per person: a nightly window in which
--                             non-critical email waits.
--   notifications             the per-person feed the bell reads, and the
--                             queue email delivery works through.
--   notification_routes       tenant-wide, admin-managed: a Slack or Teams
--                             channel, an email list, a webhook or a
--                             PagerDuty service that hears about events
--                             regardless of anyone's personal settings.
--
-- Channels: only email exists today (api.Options.Mailer). push and slack_dm
-- are modelled as columns now so the preference row has a stable shape when
-- those channels arrive, and the API reports them `available: false` so the
-- console can show them, disabled, rather than hide a plan.

-- --- Personal preferences ---------------------------------------------------

create table notification_preferences (
    id        uuid primary key,
    tenant_id uuid not null references tenants (id) on delete cascade,
    user_id   uuid not null,
    -- The event vocabulary is owned by internal/server/notify (Kind); the
    -- check here is the same list, so a typo in a client cannot create a
    -- preference for an event that will never fire.
    kind      text not null
        constraint notification_preferences_kind_check check (kind in (
            'incident.assigned', 'incident.critical', 'incident.high',
            'approval.requested', 'incident.overdue', 'rollout.halted',
            'enforcement.disabled', 'weekly.summary')),
    email     boolean not null default true,
    push      boolean not null default false,
    slack_dm  boolean not null default false,
    -- instant: as it happens. hourly/daily: batched into one digest email.
    -- The in-console feed is always instant; timing is about email only.
    timing    text not null default 'instant'
        constraint notification_preferences_timing_check check (timing in ('instant', 'hourly', 'daily')),
    updated_at timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, user_id, kind),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade
);
create index notification_preferences_tenant_idx on notification_preferences (tenant_id);

alter table notification_preferences enable row level security;
alter table notification_preferences force row level security;

create policy tenant_isolation on notification_preferences
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on notification_preferences to dlp_app, dlp_system;

-- --- Quiet hours ------------------------------------------------------------

-- Minutes since local midnight, in the person's own timezone, the same
-- representation tenants.work_start_minute already uses for working hours.
-- from_minute > to_minute is an overnight window (22:00 to 07:30) and is the
-- common case, so it is allowed rather than rejected.
create table notification_quiet_hours (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    user_id     uuid not null,
    enabled     boolean not null default false,
    from_minute integer not null default 1320
        constraint notification_quiet_hours_from_check check (from_minute between 0 and 1439),
    to_minute   integer not null default 450
        constraint notification_quiet_hours_to_check check (to_minute between 0 and 1439),
    timezone    text not null default 'UTC',
    -- "Still wake me for critical incidents and enforcement changes."
    critical_override boolean not null default true,
    updated_at  timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, user_id),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade
);
create index notification_quiet_hours_tenant_idx on notification_quiet_hours (tenant_id);

alter table notification_quiet_hours enable row level security;
alter table notification_quiet_hours force row level security;

create policy tenant_isolation on notification_quiet_hours
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on notification_quiet_hours to dlp_app, dlp_system;

-- --- The feed ---------------------------------------------------------------

-- One row per recipient per event. The bell reads `read_at is null`; email
-- delivery reads `emailed_at is null and email_after <= now()`.
--
-- title/body/link are the whole message. Deliberately no reference back to
-- the incident, event or approval beyond the link: a notification is what
-- a person sees in an email client or a phone banner, outside sign-in, and
-- the rule for what it may contain (who, which device, which channel, the
-- risk band, a link) is enforced where the text is built -- never a file
-- name, a matched value or evidence. Keeping only text here means a later
-- schema change cannot quietly start joining evidence into a digest.
create table notifications (
    id         uuid primary key,
    tenant_id  uuid not null references tenants (id) on delete cascade,
    user_id    uuid not null,
    kind       text not null,
    title      text not null,
    body       text not null default '',
    link       text not null default '',
    created_at timestamptz not null default now(),
    read_at    timestamptz,

    -- Email delivery state. email_timing is the preference as it stood when
    -- the row was written -- a person who switches "hourly" to "instant"
    -- changes future notices, not the ones already queued. 'none' means the
    -- channel was off for this kind and the row is feed-only.
    email_timing text not null default 'none'
        constraint notifications_email_timing_check check (email_timing in ('none', 'instant', 'hourly', 'daily')),
    -- The earliest the email may go: now for an instant notice, the end of
    -- the quiet-hours window for one that arrived inside it.
    email_after  timestamptz not null default now(),
    emailed_at   timestamptz,

    unique (tenant_id, id),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade
);
-- The bell: this person's newest first.
create index notifications_user_idx on notifications (tenant_id, user_id, created_at desc);
-- The digest tick: everything still owed an email, oldest first. Partial, so
-- the index stays the size of the backlog rather than the history.
create index notifications_pending_email_idx
    on notifications (email_after) where emailed_at is null and email_timing <> 'none';

alter table notifications enable row level security;
alter table notifications force row level security;

create policy tenant_isolation on notifications
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on notifications to dlp_app, dlp_system;

-- --- Workspace routing ------------------------------------------------------

-- Modelled on ticketing_destinations (0036_ticketing.sql): a signed outbound
-- HTTPS POST for the webhook-shaped kinds, with the same sealed secret and
-- the same health columns, for the same reason -- a channel that stopped
-- accepting deliveries is as interesting as one never configured.
--
-- kind decides what `destination` means:
--   slack, teams, webhook  the incoming-webhook URL; the body is the
--                          {"text": ...} shape both Slack and Teams accept.
--   email                  a comma-separated address list, sent through the
--                          same relay personal email uses.
--   pagerduty              a label for the console; the Events API v2
--                          routing key lives in secret_sealed.
create table notification_routes (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    kind        text not null
        constraint notification_routes_kind_check check (kind in ('slack', 'teams', 'email', 'webhook', 'pagerduty')),
    destination text not null,
    -- HMAC key for a webhook delivery, or the PagerDuty routing key; sealed
    -- under the tenant's KEK and never readable back, the same as
    -- ticketing_destinations.secret_sealed.
    secret_sealed bytea,
    -- Which event kinds this route hears about; the same vocabulary as
    -- notification_preferences.kind.
    events      text[] not null default '{}',
    enabled     boolean not null default true,
    -- failing is set on a failed delivery and cleared by the next success
    -- or by a successful Test, so a route that broke once does not stay
    -- red forever once it has been fixed.
    failing          boolean not null default false,
    last_delivery_at timestamptz,
    last_error       text,
    last_error_at    timestamptz,

    created_at timestamptz not null default now(),
    created_by uuid,

    unique (tenant_id, id),
    -- The column list matters -- see 0018_composite_set_null.sql.
    foreign key (tenant_id, created_by) references users (tenant_id, id)
        on delete set null (created_by)
);
create index notification_routes_tenant_idx on notification_routes (tenant_id, created_at);

alter table notification_routes enable row level security;
alter table notification_routes force row level security;

create policy tenant_isolation on notification_routes
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on notification_routes to dlp_app, dlp_system;
