-- 0490: policy context (PRD 3.2): business hours, the corporate network and
-- sites, and how old a patch may be before a device stops counting as
-- patched.
--
-- One row per workspace, absent until an administrator first saves the
-- settings; no row means none of these is configured, so a time.business_hours,
-- network or location condition has nothing to compare against on the
-- endpoint and matches nothing (the evaluator's usual stance on an unknown
-- fact). The API refuses a policy naming one while it is unset.
--
--   business_days/start/end  the working week, read by each device in its own
--                            time zone. business_timezone is the fallback the
--                            simulator uses for an event that did not report
--                            its offset.
--   corporate_subnets        [{cidr, site, country}]: an address in one puts a
--                            device on the corporate network, at that site.
--   dns_suffixes             a DNS search suffix in this list puts a device on
--                            the corporate network.
--   vpn_interfaces           an up interface whose name starts with one of
--                            these puts a device on the corporate network.
--   sites                    [{name, country}]: the country of each site a
--                            device record can name (patch_endpoints.site).
--   patch_max_age_days       os_patched holds when the device's last verified
--                            or installed patch is at most this old.
--
-- Everything here travels to devices inside the signed bundle (business hours,
-- corporate network) or the signed ops document (site and country); nothing
-- an endpoint reports is stored here.

create table if not exists policy_context_settings (
    tenant_id          uuid primary key references tenants (id) on delete cascade,
    business_days      text[] not null default '{}',
    business_start     text   not null default ''
        constraint policy_context_start_check check (business_start = '' or business_start ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    business_end       text   not null default ''
        constraint policy_context_end_check check (business_end = '' or business_end ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    business_timezone  text   not null default ''
        constraint policy_context_tz_len check (char_length(business_timezone) <= 64),
    corporate_subnets  jsonb  not null default '[]'
        constraint policy_context_subnets_array check (jsonb_typeof(corporate_subnets) = 'array'),
    dns_suffixes       text[] not null default '{}',
    vpn_interfaces     text[] not null default '{}',
    sites              jsonb  not null default '[]'
        constraint policy_context_sites_array check (jsonb_typeof(sites) = 'array'),
    patch_max_age_days integer not null default 30
        constraint policy_context_patch_age_check check (patch_max_age_days between 1 and 365),
    updated_by         uuid,
    updated_at         timestamptz not null default now()
);

alter table policy_context_settings enable row level security;
alter table policy_context_settings force row level security;
drop policy if exists tenant_isolation on policy_context_settings;
create policy tenant_isolation on policy_context_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on policy_context_settings to dlp_app, dlp_system;

-- The context an event's verdict was decided in (protocol.EventContext), so
-- the simulator replays it under the same conditions; and what set its label
-- (protocol.Classification.Source). Null on events from older agents. The
-- archive gets the same columns in the same order: the partition sweep
-- archives with `insert into events_archive select *`.
alter table events add column if not exists policy_context jsonb;
alter table events add column if not exists label_source text;
alter table events_archive add column if not exists policy_context jsonb;
alter table events_archive add column if not exists label_source text;

do $$
begin
    if not exists (select 1 from pg_constraint where conname = 'events_label_source_check') then
        alter table events add constraint events_label_source_check
            check (label_source is null or label_source in ('content', 'floor', 'rule', 'inherited')) not valid;
    end if;
    if not exists (select 1 from pg_constraint where conname = 'events_policy_context_check') then
        alter table events add constraint events_policy_context_check
            check (policy_context is null or (jsonb_typeof(policy_context) = 'object'
                   and pg_column_size(policy_context) <= 8192)) not valid;
    end if;
end$$;

-- Written by ingest right after the insert, in the same transaction.
grant update (policy_context, label_source) on events to dlp_app;
