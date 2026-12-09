-- 0527: scheduled delivery of saved reports (PRD 19, Reports).
--
-- The same cadences, run hour and delivery modes as report-pack schedules
-- (internal/server/reportpack): weekly, monthly or quarterly at 02:00 UTC,
-- delivered as an email attachment, as an emailed expiring link, or kept for
-- download. A due schedule is claimed by moving next_run_at forward in the
-- statement that selects it (for update skip locked), so every replica can
-- run the pass and each run still happens once.

create table saved_report_schedules (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    report_id   uuid not null,
    cadence     text not null
        constraint saved_report_schedules_cadence_chk check (cadence in ('weekly', 'monthly', 'quarterly')),
    delivery    text not null
        constraint saved_report_schedules_delivery_chk check (delivery in ('email', 'link', 'download')),
    format      text not null default 'pdf'
        constraint saved_report_schedules_format_chk check (format in ('csv', 'xlsx', 'pdf')),
    recipients  text[] not null default '{}'
        constraint saved_report_schedules_recipients_len check (cardinality(recipients) <= 20),
    -- compare adds the previous period of equal length, and the change in
    -- every summary figure, to each run.
    compare     boolean not null default true,
    enabled     boolean not null default true,
    next_run_at timestamptz not null,
    last_run_at timestamptz,
    last_error  text not null default '',
    created_by  uuid,
    created_at  timestamptz not null default now(),

    constraint saved_report_schedules_needs_recipients
        check (delivery = 'download' or cardinality(recipients) >= 1),
    unique (tenant_id, id),
    foreign key (tenant_id, report_id) references saved_reports (tenant_id, id) on delete cascade,
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by)
);

create index saved_report_schedules_due_idx on saved_report_schedules (next_run_at) where enabled;
create index saved_report_schedules_report_idx on saved_report_schedules (tenant_id, report_id);

alter table saved_report_schedules enable row level security;
alter table saved_report_schedules force row level security;

create policy tenant_isolation on saved_report_schedules
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on saved_report_schedules to dlp_app, dlp_system;
