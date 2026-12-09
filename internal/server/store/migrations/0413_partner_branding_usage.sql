-- PRD 45: per-partner branding shown to its customers, and per-customer usage
-- metered for the partner's billing.
--
-- Branding is the partner's display name, support contacts and a logo. The
-- logo is stored here and served by this server (PNG or JPEG, at most 64 KB),
-- so a customer's browser never fetches anything from the partner's own
-- hosts and an SVG cannot carry script into a customer's console.
--
-- Usage is one row per partner, customer and day, written by a daily sweep:
-- the most devices seen that day (a peak, so a reading later in the day never
-- lowers it), those reporting, and patch endpoints. The partner reads its
-- customers' rows; a customer reads the rows that name it.
create table partner_branding (
    partner_tenant_id uuid primary key references tenants (id) on delete cascade,
    display_name text not null default '' check (char_length(display_name) <= 120),
    support_email text not null default '' check (char_length(support_email) <= 320),
    support_url text not null default '' check (char_length(support_url) <= 500),
    support_phone text not null default '' check (char_length(support_phone) <= 40),
    logo bytea check (logo is null or octet_length(logo) <= 65536),
    logo_type text not null default '' check (logo_type in ('', 'image/png', 'image/jpeg')),
    updated_at timestamptz not null,
    updated_by text not null default ''
);

alter table partner_branding enable row level security;
alter table partner_branding force row level security;
create policy tenant_isolation on partner_branding
    using (partner_tenant_id = app_current_tenant())
    with check (partner_tenant_id = app_current_tenant());

create table partner_usage_daily (
    partner_tenant_id uuid not null references tenants (id) on delete cascade,
    customer_tenant_id uuid not null references tenants (id) on delete cascade,
    day date not null,
    devices integer not null default 0,
    reporting integer not null default 0,
    patch_endpoints integer not null default 0,
    recorded_at timestamptz not null,
    primary key (partner_tenant_id, customer_tenant_id, day)
);
create index partner_usage_daily_customer on partner_usage_daily (customer_tenant_id, day);

alter table partner_usage_daily enable row level security;
alter table partner_usage_daily force row level security;
create policy tenant_isolation on partner_usage_daily
    using (partner_tenant_id = app_current_tenant() or customer_tenant_id = app_current_tenant())
    with check (partner_tenant_id = app_current_tenant() or customer_tenant_id = app_current_tenant());

grant select, insert, update, delete on partner_branding, partner_usage_daily to dlp_app, dlp_system;
