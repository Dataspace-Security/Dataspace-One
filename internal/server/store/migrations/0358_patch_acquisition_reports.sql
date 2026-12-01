-- Migration 0358: signed acquisition status reports received from acquisition zone (A4, G-37).

create table patch_acquisition_reports (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    source       text not null default '',
    host         text not null default '',
    started_at   text not null default '',
    finished_at  text not null default '',
    outcome      text not null default 'ok',
    error        text not null default '',
    new_count    int not null default 0,
    skipped_count int not null default 0,
    bundle_id    text not null default '',
    report       jsonb not null default '{}',
    verified     boolean not null default false,
    key_id       text not null default '',
    received_at  timestamptz not null default now(),

    unique (tenant_id, id)
);

alter table patch_acquisition_reports enable row level security;
alter table patch_acquisition_reports force row level security;

create policy tenant_isolation on patch_acquisition_reports
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_acquisition_reports to dlp_app, dlp_system;

create index patch_acquisition_reports_tenant_received_idx
    on patch_acquisition_reports (tenant_id, received_at desc);
