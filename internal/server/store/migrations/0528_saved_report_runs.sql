-- 0528: produced report files (PRD 19, Reports).
--
-- Every scheduled run, and every file a share link points at, is kept as the
-- exact bytes that were produced, with their SHA-256 and, when the
-- deployment has a signing key, the same Ed25519 signature report packs
-- carry (G-83). A link or an email therefore always serves what was made at
-- the time, never a re-run against data that has since changed.
--
-- Files are kept for the workspace's report-pack keep period
-- (report_pack_settings.keep_days, three years by default); the schedule
-- pass deletes older ones.

create table saved_report_runs (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    report_id     uuid not null,
    schedule_id   uuid,
    report_name   text not null,
    format        text not null
        constraint saved_report_runs_format_chk check (format in ('csv', 'xlsx', 'pdf')),
    trigger       text not null
        constraint saved_report_runs_trigger_chk check (trigger in ('on_demand', 'scheduled', 'share')),
    period_from   date not null,
    period_to     date not null,
    file          bytea not null,
    sha256        bytea not null,
    signature     bytea,
    signer_key_id text not null default '',
    row_count     integer not null default 0,
    generated_at  timestamptz not null default now(),
    generated_by  uuid,
    emailed_to    text[] not null default '{}',
    email_error   text not null default '',

    constraint saved_report_runs_period_chk check (period_from <= period_to),
    unique (tenant_id, id),
    foreign key (tenant_id, report_id) references saved_reports (tenant_id, id) on delete cascade,
    foreign key (tenant_id, schedule_id) references saved_report_schedules (tenant_id, id)
        on delete set null (schedule_id),
    foreign key (tenant_id, generated_by) references users (tenant_id, id) on delete set null (generated_by)
);

create index saved_report_runs_report_idx on saved_report_runs (tenant_id, report_id, generated_at desc);

alter table saved_report_runs enable row level security;
alter table saved_report_runs force row level security;

create policy tenant_isolation on saved_report_runs
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on saved_report_runs to dlp_app, dlp_system;

-- A produced file is a record of what was sent: the app notes where it went
-- but never rewrites its bytes.
revoke update on saved_report_runs from dlp_app;
grant update (emailed_to, email_error) on saved_report_runs to dlp_app;
