-- 0221: integration detail (GC8).
--
-- 1. siem_delivery_hourly: what each SIEM destination was sent, per hour.
--    The forwarder adds one row's worth per delivered batch, in the same
--    transaction that advances the destination's cursor, so a batch is
--    counted exactly when it is known delivered. Hourly rather than daily
--    so the console can draw days in the reader's own time zone. "Delayed"
--    is an event delivered more than five minutes after the server received
--    it; lag_sum_seconds / sent is the hour's average delivery lag.
--
-- 2. ticketing_destinations gains two owner-visible switches:
--    * close_on_resolve: when an incident is resolved here, DSS ONE closes
--      (Jira: transitions to a done status; ServiceNow: resolves) the ticket
--      it filed for it there. Default off: today's behaviour.
--    * include_real_name: tickets to this destination carry the person's
--      real name even while the workspace shows pseudonyms. Default off,
--      so tickets keep following the workspace privacy setting.
--
-- 3. playbooks gains two conditions:
--    * device_group_ids: run only for an incident on a device in one of
--      these device groups (empty = any);
--    * sla_breached: run only when the incident has passed its SLA (its
--      escalated_at is set), for "when an incident passes its SLA".

create table if not exists siem_delivery_hourly (
    tenant_id       uuid not null references tenants (id) on delete cascade,
    destination_id  uuid not null,
    hour            timestamptz not null,
    sent            integer not null default 0 check (sent >= 0),
    delayed         integer not null default 0 check (delayed >= 0),
    lag_sum_seconds bigint  not null default 0 check (lag_sum_seconds >= 0),
    lag_max_seconds integer not null default 0 check (lag_max_seconds >= 0),

    primary key (tenant_id, destination_id, hour),
    constraint siem_delivery_hourly_on_the_hour check (hour = date_trunc('hour', hour))
);

create index if not exists siem_delivery_hourly_tenant_hour_idx on siem_delivery_hourly (tenant_id, hour desc);

alter table siem_delivery_hourly enable row level security;
alter table siem_delivery_hourly force row level security;

drop policy if exists tenant_isolation on siem_delivery_hourly;
create policy tenant_isolation on siem_delivery_hourly
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on siem_delivery_hourly to dlp_app, dlp_system;

alter table ticketing_destinations add column if not exists close_on_resolve boolean not null default false;
alter table ticketing_destinations add column if not exists include_real_name boolean not null default false;

-- Which ticket a close-on-resolve already closed, so a second resolve (after
-- a reopen) does not transition it twice.
alter table incident_tickets add column if not exists closed_there_at timestamptz;

alter table playbooks add column if not exists device_group_ids uuid[] not null default '{}';
alter table playbooks add column if not exists sla_breached boolean not null default false;
