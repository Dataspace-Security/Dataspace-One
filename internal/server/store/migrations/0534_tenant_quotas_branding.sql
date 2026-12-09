-- PRD 15: per-tenant resource quotas and per-tenant branding.
--
-- Quotas. Set by the platform operator (or, on a private install, the
-- workspace owner): a null column is "no limit", which is every workspace
-- until someone sets one. Enforced where the resource is consumed, each with
-- an error that names the quota and the number:
--   max_devices          enrolment refuses the next device;
--   max_api_calls_per_day  bearer-token (API key / OAuth) calls past it are 429;
--   max_storage_bytes    an upload that would pass it is 413 (compliance
--                        evidence and retrieved files, the bytes this server
--                        keeps on a workspace's behalf).
-- The workspace reads its own quotas; it cannot raise them. The table is
-- tenant-scoped with RLS like any other, and the write path is the
-- platform's (InSystem) or the owner's on a private install.
create table tenant_quotas (
    tenant_id              uuid primary key references tenants (id) on delete cascade,
    max_devices            integer check (max_devices is null or max_devices >= 0),
    max_api_calls_per_day  integer check (max_api_calls_per_day is null or max_api_calls_per_day >= 0),
    max_storage_bytes      bigint  check (max_storage_bytes is null or max_storage_bytes >= 0),
    updated_by             text not null default '',
    updated_at             timestamptz not null default now()
);

alter table tenant_quotas enable row level security;
alter table tenant_quotas force row level security;
create policy tenant_isolation on tenant_quotas
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on tenant_quotas to dlp_app, dlp_system;

-- Branding. The workspace's own product name, colours and logo on its
-- console and on the prompts its people see on their devices (carried in
-- the signed policy bundle). Partner branding (0413) is the partner's name
-- on its customers' consoles; this is the customer's own and wins where both
-- exist. The logo has the partner logo's rules: PNG or JPEG, at most 64 KB,
-- stored and served here so a browser never fetches it from elsewhere and an
-- SVG can never carry script.
create table tenant_branding (
    tenant_id     uuid primary key references tenants (id) on delete cascade,
    product_name  text not null default '' check (char_length(product_name) <= 60),
    primary_color text not null default '' check (primary_color = '' or primary_color ~ '^#[0-9a-fA-F]{6}$'),
    accent_color  text not null default '' check (accent_color = '' or accent_color ~ '^#[0-9a-fA-F]{6}$'),
    logo          bytea check (logo is null or octet_length(logo) <= 65536),
    logo_type     text not null default '' check (logo_type in ('', 'image/png', 'image/jpeg')),
    updated_by    text not null default '',
    updated_at    timestamptz not null default now()
);

alter table tenant_branding enable row level security;
alter table tenant_branding force row level security;
create policy tenant_isolation on tenant_branding
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on tenant_branding to dlp_app, dlp_system;
