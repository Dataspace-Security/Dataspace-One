-- Migration 0330: patch reports log.
--
-- Every generated report is recorded here so the console can offer a history
-- of what was exported, when and by whom. The task specifies the following
-- kinds and formats.

create table patch_reports (
    id          uuid primary key default gen_random_uuid(),
    tenant_id   uuid not null,
    kind        text not null
        constraint patch_reports_kind_check
            check (kind in ('compliance','deployment','endpoint','evidence','fleet_trend')),
    format      text not null
        constraint patch_reports_format_check
            check (format in ('csv','pdf')),
    params      jsonb not null default '{}'::jsonb,
    file_sha256 text,
    file_size   integer,
    generated_by text,
    generated_at timestamptz not null default now(),
    expires_at  timestamptz
);

create index patch_reports_tenant_idx on patch_reports (tenant_id, generated_at desc);

alter table patch_reports enable row level security;
alter table patch_reports force row level security;
create policy tenant_isolation on patch_reports
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on patch_reports to dlp_app, dlp_system;
