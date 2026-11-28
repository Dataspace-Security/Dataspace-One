-- Phase 7: patching live.
--
-- What a tenant needs to run patching from one page and believe its number:
--
--   * what each package is (classification) and which CVEs it fixes, so a
--     patch that fixes a CISA KEV vulnerability can be ranked first;
--   * the KEV catalogue itself, imported by an operator the way a package
--     bundle is (a file posted to the API), per tenant;
--   * deferrals ("not this one, not yet") and auto-approve rules ("Critical
--     security updates for the pilot ring after 24 h");
--   * deployments that travel the same fleet rings as policy bundles and agent
--     updates (pilot, canary, early, broad, general), with a soak time, a
--     success-rate gate and a way to pull a release back from the outer rings;
--   * the tenant's reboot policy and each device's reboot state;
--   * a register of compensating controls for what cannot be patched.
--
-- Every new tenant table carries forced row-level security, as its
-- neighbours do (0064-0067), and is listed in store/isolation_test.go.

-- 1. What a package is and what it fixes ----------------------------------

-- Empty means "derive it" (internal/server/patch/classify.go): a KB is a
-- security update, an application installer is third-party.
alter table patch_packages
    add column classification text not null default ''
        check (classification in ('', 'security', 'critical', 'feature', 'driver', 'third_party'));

create table patch_package_cves (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    package_id text not null,
    cve_id     text not null check (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    added_by   text not null default '',
    added_at   timestamptz not null default now(),

    primary key (tenant_id, package_id, cve_id),
    foreign key (tenant_id, package_id)
        references patch_packages (tenant_id, package_id) on delete cascade
);
create index patch_package_cves_cve_idx on patch_package_cves (tenant_id, cve_id);

alter table patch_package_cves enable row level security;
alter table patch_package_cves force row level security;
create policy tenant_isolation on patch_package_cves
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_package_cves to dlp_app, dlp_system;

-- 2. CISA Known Exploited Vulnerabilities ---------------------------------

-- The catalogue as last imported. An import replaces the tenant's rows whole,
-- so a CVE CISA removed stops ranking a patch first.
create table patch_kev (
    tenant_id          uuid not null references tenants (id) on delete cascade,
    cve_id             text not null check (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    vendor_project     text not null default '',
    product            text not null default '',
    vulnerability_name text not null default '',
    date_added         date,
    due_date           date,
    known_ransomware   text not null default '',
    short_description  text not null default '',

    primary key (tenant_id, cve_id)
);

alter table patch_kev enable row level security;
alter table patch_kev force row level security;
create policy tenant_isolation on patch_kev
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_kev to dlp_app, dlp_system;

-- One row per import: which feed version, how many entries, who, and the
-- SHA-256 of the file, so "which KEV list ranked this?" has an answer.
create table patch_kev_imports (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    catalog_version text not null default '',
    date_released   text not null default '',
    entries         int not null check (entries >= 0),
    sha256          text not null,
    imported_by     text not null,
    imported_at     timestamptz not null default now()
);
create index patch_kev_imports_tenant_idx on patch_kev_imports (tenant_id, imported_at desc);

alter table patch_kev_imports enable row level security;
alter table patch_kev_imports force row level security;
create policy tenant_isolation on patch_kev_imports
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_kev_imports to dlp_app, dlp_system;

-- 3. Deferrals: "not this patch, not before <until>" -----------------------

create table patch_package_deferrals (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    package_id  text not null,
    until       timestamptz not null,
    reason      text not null check (length(btrim(reason)) > 0),
    deferred_by text not null,
    deferred_at timestamptz not null default now(),

    primary key (tenant_id, package_id),
    foreign key (tenant_id, package_id)
        references patch_packages (tenant_id, package_id) on delete cascade
);

alter table patch_package_deferrals enable row level security;
alter table patch_package_deferrals force row level security;
create policy tenant_isolation on patch_package_deferrals
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_package_deferrals to dlp_app, dlp_system;

-- 4. Auto-approve rules ----------------------------------------------------

-- A rule is a standing approval written by a person: packages that match it
-- and have waited delay_hours since they arrived are approved (as one
-- approver) and deployed through the fleet rings up to max_ring.
create table patch_auto_approve_rules (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    name            text not null check (length(btrim(name)) between 1 and 120),
    enabled         boolean not null default true,
    -- Empty arrays mean "any".
    classifications jsonb not null default '[]',
    severities      jsonb not null default '[]',
    kev_only        boolean not null default false,
    delay_hours     int not null default 24 check (delay_hours between 0 and 8760),
    -- The outermost fleet ring (0 pilot .. 4 general) the rule may take a
    -- package to on its own. Beyond it a person widens the deployment.
    max_ring        int not null default 0 check (max_ring between 0 and 4),
    speed           text not null default 'standard' check (speed in ('standard', 'cautious', 'emergency')),
    created_by      text not null,
    created_at      timestamptz not null default now(),
    updated_by      text not null default '',
    updated_at      timestamptz not null default now(),
    last_run_at     timestamptz,
    last_result     text not null default '',

    unique (tenant_id, id)
);

alter table patch_auto_approve_rules enable row level security;
alter table patch_auto_approve_rules force row level security;
create policy tenant_isolation on patch_auto_approve_rules
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_auto_approve_rules to dlp_app, dlp_system;

-- 5. Deployments through the fleet rings -----------------------------------

-- ring_mode 'groups' is the deployment as it was: named rings of device
-- groups. 'fleet' uses the rings every device already has for policy bundles
-- and agent updates (devices.rollout_ring), so a pilot machine is a pilot
-- machine for all three. soak_minutes and min_success_pct gate promotion;
-- auto_ring_limit is the last ring the promoter may widen to on its own.
alter table patch_deployments
    add column ring_mode       text not null default 'groups' check (ring_mode in ('groups', 'fleet')),
    add column speed           text not null default '' check (speed in ('', 'standard', 'cautious', 'emergency')),
    add column soak_minutes    int not null default 0 check (soak_minutes between 0 and 43200),
    add column min_success_pct int not null default 0 check (min_success_pct between 0 and 100),
    add column auto_ring_limit int not null default 9 check (auto_ring_limit between 0 and 9),
    add column ring_entered_at text not null default '',
    add column source          text not null default 'manual' check (source in ('manual', 'rule', 'expedite')),
    add column rule_id         uuid;

-- 6. Reboots ---------------------------------------------------------------

-- The tenant's reboot policy, sent to devices on every patch sync. No row
-- means devices follow each deployment's own reboot rule, as before.
create table patch_settings (
    tenant_id          uuid primary key references tenants (id) on delete cascade,
    reboot_mode        text not null default 'deferrable' check (reboot_mode in ('never', 'window', 'deferrable')),
    max_deferrals      int not null default 3 check (max_deferrals between 0 and 20),
    max_defer_hours    int not null default 48 check (max_defer_hours between 0 and 720),
    defer_step_minutes int not null default 60 check (defer_step_minutes between 5 and 1440),
    window_start       text not null default '' check (window_start = '' or window_start ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    window_end         text not null default '' check (window_end = '' or window_end ~ '^([01][0-9]|2[0-3]):[0-5][0-9]$'),
    countdown_minutes  int not null default 10 check (countdown_minutes between 1 and 120),
    updated_by         text not null default '',
    updated_at         timestamptz not null default now(),

    check ((window_start = '') = (window_end = ''))
);

alter table patch_settings enable row level security;
alter table patch_settings force row level security;
create policy tenant_isolation on patch_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_settings to dlp_app, dlp_system;

-- What the device last said about its pending restart.
alter table patch_endpoints
    add column reboot_pending_since text not null default '',
    add column reboot_deferrals     int not null default 0,
    add column reboot_forced_at     text not null default '';

-- 7. Compensating controls -------------------------------------------------

-- For a vulnerability that cannot be patched yet: what is done instead, on
-- which devices, who owns it and when it is looked at again. An active control
-- whose review date has not passed keeps the patch it covers from counting
-- against a device's compliance; an overdue one stops counting.
create table patch_compensating_controls (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    cve_id        text not null default '' check (cve_id = '' or cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    package_id    text not null default '',
    -- Endpoint ids the control covers; empty means every affected device.
    endpoint_ids  jsonb not null default '[]',
    control       text not null check (control in ('isolated_network', 'app_disabled', 'feature_disabled',
                                                   'firewall_rule', 'virtual_patch', 'extra_monitoring', 'other')),
    description   text not null default '',
    owner         text not null check (length(btrim(owner)) between 1 and 200),
    review_date   date not null,
    created_by    text not null,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),
    retired_at    timestamptz,
    retired_by    text not null default '',
    retire_reason text not null default '',

    check (cve_id <> '' or package_id <> ''),
    unique (tenant_id, id)
);
create index patch_compensating_controls_tenant_idx on patch_compensating_controls (tenant_id, retired_at);

alter table patch_compensating_controls enable row level security;
alter table patch_compensating_controls force row level security;
create policy tenant_isolation on patch_compensating_controls
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_compensating_controls to dlp_app, dlp_system;

-- 8. "Expedite this KEV patch now" can be put behind a second person ------

-- Replaced whole, as 0097 did: every earlier action stays.
alter table change_approval_settings
    drop constraint change_approval_settings_action_check,
    add constraint change_approval_settings_action_check
        check (action in ('enforcement.disable', 'retention.change', 'billing.change', 'bundle.publish',
                          'agent.secrets.rotate', 'patch.expedite'));
alter table change_approvals
    drop constraint change_approvals_action_check,
    add constraint change_approvals_action_check
        check (action in ('enforcement.disable', 'retention.change', 'billing.change', 'bundle.publish',
                          'agent.secrets.rotate', 'patch.expedite'));
