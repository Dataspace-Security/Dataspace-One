-- Auto-approval (PRD 44): rules narrowed by vendor, product and version
-- range; a Patch Tuesday trigger; a known-exploited fast track; and holds
-- that stop every rule for a product or version.

alter table patch_auto_approve_rules
    add column vendors     jsonb not null default '[]',
    add column products    jsonb not null default '[]',
    add column version_min text  not null default '',
    add column version_max text  not null default '',
    -- arrival: DelayHours after the patch reached the catalogue (as before).
    -- patch_tuesday: from the month's second Tuesday plus offset days.
    add column trigger     text  not null default 'arrival' check (trigger in ('arrival', 'patch_tuesday')),
    add column patch_tuesday_offset_days int not null default 0
        check (patch_tuesday_offset_days between 0 and 27),
    add column patch_tuesday_tz text not null default 'UTC',
    -- A known-exploited patch skips the delay and the trigger, goes at
    -- emergency speed and may reach kev_max_ring on its own.
    add column kev_fast_track boolean not null default false,
    add column kev_max_ring   int not null default 0 check (kev_max_ring between 0 and 4);

create table patch_rule_holds (
    id         uuid primary key,
    tenant_id  uuid not null references tenants (id) on delete cascade,
    vendor     text not null default '',
    product    text not null default '',
    -- Empty holds every version; otherwise the exact version.
    version    text not null default '',
    reason     text not null check (length(btrim(reason)) between 1 and 500),
    until      timestamptz,
    created_by text not null,
    created_at timestamptz not null default now(),
    check (vendor <> '' or product <> '')
);

alter table patch_rule_holds enable row level security;
alter table patch_rule_holds force row level security;
create policy tenant_isolation on patch_rule_holds
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_rule_holds to dlp_app, dlp_system;
