-- A patch relay is an enrolled agent an administrator has chosen to serve
-- package bytes to the other devices at its site (feature 35): devices try
-- it before the site mirror and the server, over mutual TLS with the
-- workspace's own device certificates, and the signed ticket still checks
-- every byte. A gateway relay also fetches what it does not hold from the
-- server, for devices at the site that cannot reach the internet.
--
-- The assignment reaches the relay in its signed ops document: a listening
-- port is opened only on the tenant key's say-so.
create table patch_relays (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    device_id  uuid not null,
    site       text not null,
    port       integer not null check (port between 1024 and 65535),
    gateway    boolean not null default false,
    -- MB of package bytes the relay keeps; the oldest go first.
    cache_mb   integer not null default 20480 check (cache_mb between 512 and 1048576),
    created_at timestamptz not null default now(),
    created_by text not null default '',

    primary key (tenant_id, device_id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

create index patch_relays_site on patch_relays (tenant_id, site);

alter table patch_relays enable row level security;
alter table patch_relays force row level security;

create policy tenant_isolation on patch_relays
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_relays to dlp_app, dlp_system;
