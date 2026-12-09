-- 0552: insider-risk indicators (PRD 4 and 5).
--
-- Rule 23: everything here is an indicator for a person to review. Nothing
-- in these tables blocks, disciplines or reports anyone on its own; the only
-- way risk changes what the product does to a person is a policy condition an
-- administrator wrote.
--
--   1. insider_risk_settings: the repeat-offender window and threshold, the
--      cross-channel correlation window, and how far above a person's own
--      baseline an anomaly detector fires.
--   2. risk_anomalies: one detector firing for one person on one day, waiting
--      for review. Unique per (detector, person, day), so a rerun of the
--      detectors updates rather than duplicates.

create table insider_risk_settings (
    tenant_id               uuid primary key references tenants (id) on delete cascade,
    repeat_window_days      integer not null default 30
        constraint insider_risk_repeat_window_check check (repeat_window_days between 1 and 365),
    repeat_threshold        integer not null default 3
        constraint insider_risk_repeat_threshold_check check (repeat_threshold between 2 and 100),
    correlation_window_hours integer not null default 72
        constraint insider_risk_correlation_check check (correlation_window_hours between 1 and 720),
    -- An anomaly is at least this many times the person's 14-day median, and
    -- at least anomaly_min_count in absolute terms (bytes for USB volume are
    -- counted in megabytes).
    anomaly_multiplier      numeric(4,1) not null default 3.0
        constraint insider_risk_multiplier_check check (anomaly_multiplier between 1.5 and 50),
    anomaly_min_count       integer not null default 20
        constraint insider_risk_min_count_check check (anomaly_min_count between 1 and 100000),
    updated_by              uuid,
    updated_at              timestamptz not null default now(),
    foreign key (tenant_id, updated_by) references users (tenant_id, id) on delete set null (updated_by)
);
alter table insider_risk_settings enable row level security;
alter table insider_risk_settings force row level security;
create policy tenant_isolation on insider_risk_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on insider_risk_settings to dlp_app, dlp_system;

create table risk_anomalies (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    detector     text not null
        constraint risk_anomalies_detector_check
            check (detector in ('bulk_copy', 'usb_volume', 'printing', 'downloads')),
    user_ref     text not null
        constraint risk_anomalies_user_len check (length(user_ref) between 1 and 512),
    day          date not null,
    observed     double precision not null,
    baseline     double precision not null,
    unit         text not null default 'events'
        constraint risk_anomalies_unit_check check (unit in ('events', 'megabytes')),
    status       text not null default 'open'
        constraint risk_anomalies_status_check check (status in ('open', 'reviewed', 'dismissed')),
    reviewed_by  uuid,
    reviewed_at  timestamptz,
    review_note  text
        constraint risk_anomalies_note_len check (review_note is null or length(review_note) <= 1000),
    created_at   timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, detector, user_ref, day),
    foreign key (tenant_id, reviewed_by) references users (tenant_id, id) on delete set null (reviewed_by)
);
create index risk_anomalies_queue_idx on risk_anomalies (tenant_id, status, day desc);
create index risk_anomalies_user_idx on risk_anomalies (tenant_id, user_ref, day desc);

alter table risk_anomalies enable row level security;
alter table risk_anomalies force row level security;
create policy tenant_isolation on risk_anomalies
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update on risk_anomalies to dlp_app;
grant select, insert, update, delete on risk_anomalies to dlp_system;

-- The correlation and timeline reads look up a person's or a file's events
-- across channels inside a window.
create index if not exists events_actor_time_idx on events (tenant_id, actor_user, occurred_at desc)
    where actor_user is not null;
create index if not exists events_sha_time_idx on events (tenant_id, object_sha256, occurred_at desc)
    where object_sha256 is not null;
create index if not exists incidents_user_time_idx on incidents (tenant_id, user_ref, first_seen desc)
    where user_ref is not null;

-- Notification kinds for the three features, the 0118 way.
do $$
declare
    def  text;
    k    text;
begin
    foreach k in array array['cleanup.overdue', 'insider.indicator', 'service_request.filed', 'service_request.decided'] loop
        select pg_get_constraintdef(c.oid) into def
        from pg_constraint c
        where c.conrelid = 'notification_preferences'::regclass
          and c.conname = 'notification_preferences_kind_check';
        if def is null then
            raise exception 'notification_preferences_kind_check not found';
        end if;
        if position(k in def) = 0 then
            execute 'alter table notification_preferences drop constraint notification_preferences_kind_check';
            execute 'alter table notification_preferences add constraint notification_preferences_kind_check '
                || replace(def, 'ARRAY[', 'ARRAY[' || quote_literal(k) || '::text, ');
        end if;
    end loop;
end $$;
