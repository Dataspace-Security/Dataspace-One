-- Operator labels for AI hosts. Enterprise and consumer are names the
-- workspace chose. This table is not a vendor's contract status.

create table ai_host_tiers (
    tenant_id uuid not null references tenants (id) on delete cascade,
    host text not null,
    tier text not null,
    primary key (tenant_id, host),
    constraint ai_host_tiers_host check (
        host = lower(host) and char_length(host) between 3 and 200 and position('.' in host) > 1
    ),
    constraint ai_host_tiers_tier check (tier in ('enterprise', 'consumer'))
);

alter table ai_host_tiers enable row level security;
alter table ai_host_tiers force row level security;

create policy tenant_isolation on ai_host_tiers
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on ai_host_tiers to dlp_app, dlp_system;
