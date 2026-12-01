-- Migration 0354: named report profiles with versioned history (G-87).
--
-- A profile is a saved answer to "which frameworks, over what period, in
-- which format" -- the recurring report a regulator or board asks for. Editing
-- a profile bumps its version and records the previous configuration in
-- report_profile_versions, so a generated pack can say "profile S1 version 3"
-- and an auditor can read back exactly what version 3 configured.
--
-- Profiles and their history belong to the tenant; versions cascade with the
-- profile.

create table report_profiles (
    id         uuid primary key,
    tenant_id  uuid not null references tenants (id) on delete cascade,
    name       text not null
        check (char_length(trim(name)) between 1 and 120),
    -- The configuration: frameworks, period length, format, redaction, etc.
    -- Free-form JSON on purpose: the profile UI evolves, and a versioned
    -- history of a fixed column set would freeze the shape in stone.
    config     jsonb not null default '{}',
    version    int not null default 1 check (version >= 1),
    created_by text not null default '',
    created_at timestamptz not null default now(),
    updated_by text not null default '',
    updated_at timestamptz not null default now(),

    unique (tenant_id, id)
);

alter table report_profiles enable row level security;
alter table report_profiles force row level security;

create policy tenant_isolation on report_profiles
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on report_profiles to dlp_app, dlp_system;

create index report_profiles_tenant_idx on report_profiles (tenant_id);

-- One history row per version of a profile, newest kept on the profile row
-- itself (version N), older ones here (1..N-1). Append-only within a
-- tenant: a version is never edited, only superseded.
create table report_profile_versions (
    id         uuid primary key,
    tenant_id  uuid not null references tenants (id) on delete cascade,
    profile_id uuid not null,
    version    int not null check (version >= 1),
    config     jsonb not null,
    created_by text not null default '',
    created_at timestamptz not null default now(),

    unique (tenant_id, profile_id, version),
    foreign key (tenant_id, profile_id)
        references report_profiles (tenant_id, id) on delete cascade
);

alter table report_profile_versions enable row level security;
alter table report_profile_versions force row level security;

create policy tenant_isolation on report_profile_versions
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert on report_profile_versions to dlp_app, dlp_system;
grant delete on report_profile_versions to dlp_system;

create index report_profile_versions_profile_idx
    on report_profile_versions (tenant_id, profile_id, version desc);
