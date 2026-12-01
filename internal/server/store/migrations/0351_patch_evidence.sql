-- Migration 0351: patch evidence copies (rejected bundles and virus detections).
--
-- When a bundle is rejected (intake check failure or virus detected) a copy
-- of the bundle file is retained as evidence. This table records the copy's
-- location and the reason for retention, so an auditor can verify what the
-- server refused without the original file being served or modified.

create table patch_evidence (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    bundle_id       text not null default '',
    package_id      text not null default '',
    evidence_type   text not null default ''
        check (evidence_type in ('rejected_bundle','rejected_package','virus_detected','scan_error')),
    file_path       text not null default '',
    file_sha256     text not null default '',
    file_size       bigint not null default 0,
    scan_result     text not null default '',
    scan_details    jsonb not null default '{}',
    recorded_at     timestamptz not null default now(),
    recorded_by     text not null default '',

    unique (tenant_id, id)
);

alter table patch_evidence enable row level security;
alter table patch_evidence force row level security;

create policy tenant_isolation on patch_evidence
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_evidence to dlp_app, dlp_system;

create index patch_evidence_tenant_bundle_idx
    on patch_evidence (tenant_id, bundle_id);

create index patch_evidence_tenant_type_idx
    on patch_evidence (tenant_id, evidence_type);
