-- Device-to-device patch sharing (feature 35): at a site where it is on,
-- every device serves the packages it has downloaded to the site's other
-- devices, and a device's download grant lists peers that already hold the
-- package. The same mutual-TLS relay server and signed-ticket checks as a
-- designated relay (0428); a designated relay keeps its own settings.
create table patch_peer_sharing (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    site       text not null,
    port       integer not null check (port between 1024 and 65535),
    -- MB each device keeps for its peers; the oldest go first.
    cache_mb   integer not null default 4096 check (cache_mb between 256 and 1048576),
    updated_at timestamptz not null default now(),
    updated_by text not null default '',

    primary key (tenant_id, site)
);

alter table patch_peer_sharing enable row level security;
alter table patch_peer_sharing force row level security;

create policy tenant_isolation on patch_peer_sharing
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_peer_sharing to dlp_app, dlp_system;
