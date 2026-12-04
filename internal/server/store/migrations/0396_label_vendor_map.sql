-- Map a customer's Purview / Google Workspace sensitivity-label id to one of
-- this product's ranks. Config only — no live vendor API call yet.

create table label_vendor_map (
    tenant_id uuid not null references tenants (id) on delete cascade,
    vendor text not null,
    vendor_label_id text not null,
    rank_name text not null,
    primary key (tenant_id, vendor, vendor_label_id),
    constraint label_vendor_map_vendor check (vendor in ('purview', 'workspace')),
    constraint label_vendor_map_rank check (rank_name in (
        'PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED', 'HIGHLY_RESTRICTED'
    ))
);

alter table label_vendor_map enable row level security;
alter table label_vendor_map force row level security;

create policy tenant_isolation on label_vendor_map
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on label_vendor_map to dlp_app, dlp_system;
