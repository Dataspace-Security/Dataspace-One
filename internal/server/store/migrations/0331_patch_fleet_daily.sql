-- Migration 0331: patch fleet daily trend.
--
-- One row per tenant per calendar date: the fleet's compliance snapshot as
-- computed by the automation pass. This is what G-81 stores so the trend
-- chart can read it.

create table patch_fleet_daily (
    tenant_id          uuid not null,
    date               date not null,
    compliant          integer not null default 0,
    missing            integer not null default 0,
    updates_available  integer not null default 0,
    out_of_support     integer not null default 0,
    restart_needed     integer not null default 0,
    failed             integer not null default 0,
    not_compliant      integer not null default 0,
    offline            integer not null default 0,
    inventory_stale    integer not null default 0,
    lost_after_install integer not null default 0,
    waiting_first_checkin integer not null default 0,
    retired            integer not null default 0,
    total              integer not null default 0,
    compliance_pct     numeric(5,2),

    primary key (tenant_id, date)
);

create index patch_fleet_daily_tenant_idx on patch_fleet_daily (tenant_id, date desc);

alter table patch_fleet_daily enable row level security;
alter table patch_fleet_daily force row level security;
create policy tenant_isolation on patch_fleet_daily
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_fleet_daily to dlp_app, dlp_system;
