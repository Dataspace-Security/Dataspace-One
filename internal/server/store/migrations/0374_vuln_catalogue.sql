-- The vulnerability catalogue a workspace imported, and the findings an
-- agent reported after matching it to versions that agent had read.
-- One catalogue per workspace. A new import replaces it. A finding report
-- replaces that device's findings.

create table vuln_catalogue (
    tenant_id uuid primary key references tenants (id) on delete cascade,
    source text not null,
    imported_at timestamptz not null,
    record_count integer not null,
    payload bytea not null,
    signature bytea not null
);

alter table vuln_catalogue enable row level security;
alter table vuln_catalogue force row level security;

create policy tenant_isolation on vuln_catalogue
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on vuln_catalogue to dlp_app, dlp_system;

create table vuln_findings (
    tenant_id uuid not null references tenants (id) on delete cascade,
    device_id uuid not null references devices (id) on delete cascade,
    product text not null,
    version text not null,
    cve text not null,
    title text not null,
    reported_at timestamptz not null,
    primary key (tenant_id, device_id, cve, product, version)
);

alter table vuln_findings enable row level security;
alter table vuln_findings force row level security;

create policy tenant_isolation on vuln_findings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on vuln_findings to dlp_app, dlp_system;
