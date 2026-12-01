-- CVSS and EPSS for CVEs a tenant has imported. The server does not call
-- NVD or FIRST: an air-gapped install posts the file, the same way it posts
-- the CISA KEV catalogue. A missing row means that CVE has no imported score.

create table patch_cve_scores (
    tenant_id        uuid not null references tenants (id) on delete cascade,
    cve_id           text not null check (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    cvss_score       numeric(4,1),
    cvss_version     text not null default '',
    epss             numeric(6,5),
    epss_percentile  numeric(6,5),
    source           text not null default '',
    scored_at        timestamptz not null default now(),
    primary key (tenant_id, cve_id),
    check (cvss_score is null or (cvss_score >= 0 and cvss_score <= 10)),
    check (epss is null or (epss >= 0 and epss <= 1)),
    check (epss_percentile is null or (epss_percentile >= 0 and epss_percentile <= 1))
);

alter table patch_cve_scores enable row level security;
alter table patch_cve_scores force row level security;
create policy tenant_isolation on patch_cve_scores
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on patch_cve_scores to dlp_app, dlp_system;
