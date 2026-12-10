-- PRD 36 (P2) air-gapped operation and region-aware distribution.

-- Offline bundles imported into a workspace: which bundle, when it was
-- issued and when it expires (the console warns when the feed is stale),
-- which sections were applied and who imported it. A bundle id imports once.
create table airgap_imports (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    id            uuid not null,
    bundle_id     text not null check (char_length(bundle_id) between 1 and 64),
    kind          text not null check (kind in ('monthly', 'kev_emergency')),
    issued_at     timestamptz not null,
    expires_at    timestamptz not null,
    key_id        text not null,
    sections      text[] not null default '{}',
    agent_version text not null default '',
    summary       jsonb not null default '{}',
    imported_by   text not null,
    imported_at   timestamptz not null default now(),
    primary key (tenant_id, id),
    unique (tenant_id, bundle_id)
);

alter table airgap_imports enable row level security;
alter table airgap_imports force row level security;
create policy tenant_isolation on airgap_imports
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on airgap_imports to dlp_app, dlp_system;

-- Offline licence renewals, deployment-wide like the licence itself (no
-- tenant, no RLS; read and written through the system pool only). Kept so
-- a restart keeps a renewal uploaded while running.
create table license_renewals (
    id          uuid primary key default gen_random_uuid(),
    license_id  text not null,
    token       text not null check (char_length(token) <= 20000),
    expires_at  timestamptz not null,
    uploaded_by text not null,
    uploaded_at timestamptz not null default now()
);
revoke all on license_renewals from dlp_app;
grant select, insert on license_renewals to dlp_system;

-- Distribution regions: per region, the object storage endpoint devices
-- fetch package copies from (addressed by SHA-256), and which sites belong
-- to it. A device's region is its site's region, else the default region.
-- Agents are told their region's endpoints in the signed ops document.
create table distribution_regions (
    tenant_id        uuid not null references tenants (id) on delete cascade,
    region           text not null check (region ~ '^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]$'),
    object_store_url text not null default '' check (object_store_url = '' or object_store_url ~ '^https://[^?#@ ]+$'),
    is_default       boolean not null default false,
    updated_at       timestamptz not null default now(),
    primary key (tenant_id, region)
);
create unique index distribution_regions_default_idx on distribution_regions (tenant_id) where is_default;

alter table distribution_regions enable row level security;
alter table distribution_regions force row level security;
create policy tenant_isolation on distribution_regions
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on distribution_regions to dlp_app, dlp_system;

create table distribution_region_sites (
    tenant_id uuid not null references tenants (id) on delete cascade,
    site      text not null check (char_length(site) between 1 and 200),
    region    text not null,
    primary key (tenant_id, site),
    foreign key (tenant_id, region) references distribution_regions (tenant_id, region) on delete cascade
);

alter table distribution_region_sites enable row level security;
alter table distribution_region_sites force row level security;
create policy tenant_isolation on distribution_region_sites
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on distribution_region_sites to dlp_app, dlp_system;
