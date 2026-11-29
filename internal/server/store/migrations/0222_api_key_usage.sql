-- 0222: API usage metrics (GC9).
--
-- One row per API key (service-account token) per hour: how many calls it
-- made and how they were answered -- 2xx/3xx, 4xx other than 429, 429 (the
-- per-caller rate limit) and 5xx -- plus the User-Agent of its most recent
-- call, which is what the console shows as the client a key was last used
-- from. Only keys are counted: console sessions are people, and counting
-- their requests would be activity tracking this product does not do.
--
-- Hourly so the console can draw days in the reader's time zone and a
-- 24-hour view. Rows older than the retention sweep's horizon may be
-- deleted; nothing else reads them.

create table if not exists api_key_usage_hourly (
    tenant_id      uuid not null references tenants (id) on delete cascade,
    token_id       uuid not null,
    hour           timestamptz not null,
    calls          integer not null default 0 check (calls >= 0),
    ok             integer not null default 0 check (ok >= 0),
    client_errors  integer not null default 0 check (client_errors >= 0),
    rate_limited   integer not null default 0 check (rate_limited >= 0),
    server_errors  integer not null default 0 check (server_errors >= 0),
    last_client    text not null default ''
        constraint api_key_usage_hourly_client_len check (length(last_client) <= 120),
    last_at        timestamptz,

    primary key (tenant_id, token_id, hour),
    constraint api_key_usage_hourly_on_the_hour check (hour = date_trunc('hour', hour))
);

create index if not exists api_key_usage_hourly_tenant_hour_idx on api_key_usage_hourly (tenant_id, hour desc);

alter table api_key_usage_hourly enable row level security;
alter table api_key_usage_hourly force row level security;

drop policy if exists tenant_isolation on api_key_usage_hourly;
create policy tenant_isolation on api_key_usage_hourly
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on api_key_usage_hourly to dlp_app, dlp_system;
