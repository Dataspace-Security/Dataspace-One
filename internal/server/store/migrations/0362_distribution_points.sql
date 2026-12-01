-- A site distribution point is an https origin that already has the
-- package bytes, named by their sha256. The download grant offers that
-- URL first. The central store remains the fallback, and the signed
-- ticket still checks the bytes. This is not a replication hierarchy:
-- nothing here copies objects between sites.

create table patch_distribution_points (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    site       text not null,
    base_url   text not null,
    updated_at timestamptz not null default now(),

    primary key (tenant_id, site)
);

alter table patch_distribution_points enable row level security;
alter table patch_distribution_points force row level security;

create policy tenant_isolation on patch_distribution_points
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_distribution_points to dlp_app, dlp_system;
