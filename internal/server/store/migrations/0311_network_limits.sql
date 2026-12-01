-- Migration 0311: network limits (fleet and per-site).
--
-- Fleet-wide default caps plus per-site overrides. The dispatcher and the
-- download grant consult the effective limit before issuing a presigned URL or
-- streaming bytes.

create table patch_network_limits (
    id                  uuid primary key,
    tenant_id           uuid not null references tenants (id) on delete cascade,
    scope               text not null check (scope in ('fleet', 'site')),
    site                text,
    download_cap_kbps   integer not null default 0 check (download_cap_kbps >= 0),
    speed_limit_kbps    integer not null default 0 check (speed_limit_kbps >= 0),
    override_parent     boolean not null default false,
    created_by          text not null,
    created_at          timestamptz not null default now(),
    updated_at          timestamptz not null default now(),

    constraint patch_network_limits_site_required check ((scope = 'site') = (site is not null and site <> '')),
    unique (tenant_id, scope, site)
);

alter table patch_network_limits enable row level security;
alter table patch_network_limits force row level security;

drop policy if exists tenant_isolation on patch_network_limits;
create policy tenant_isolation on patch_network_limits
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_network_limits to dlp_app, dlp_system;
