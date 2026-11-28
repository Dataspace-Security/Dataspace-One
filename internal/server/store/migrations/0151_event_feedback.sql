-- 0151: an analyst's "Not sensitive?" on one event (GA14).
--
-- The employee could already report a false positive from the block or warn
-- message (employee_fp_reports), and an analyst could resolve a whole
-- incident as a false positive. Neither says "this one match, on this one
-- event, was not the data the detector thinks it was" -- which is the signal
-- a detector is tuned on, and the only one available for an event that
-- opened no incident (a log-only policy, a trusted destination).
--
-- One row per (event, analyst): reporting twice is an update, not a second
-- vote. The event is named by its UUID and occurred_at (the partition key of
-- events, 0076), without a foreign key: events is partitioned and archived
-- (0133), and the retention sweep drops whole partitions, which a foreign key
-- would block. A report about an event that has since aged out stays a
-- countable fact about the detector, which is what it is for.

create table if not exists event_feedback (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    event_id    uuid not null,
    occurred_at timestamptz not null,
    -- The detector the analyst says misfired, from the event's own matches;
    -- '' when the event matched none by name (a dataset or label floor).
    detector    text not null default ''
        constraint event_feedback_detector_len check (length(detector) <= 200),
    note        text not null default ''
        constraint event_feedback_note_len check (length(note) <= 2000),
    reported_by uuid,
    reported_at timestamptz not null default now(),

    constraint event_feedback_one_per_analyst unique (tenant_id, event_id, reported_by),
    foreign key (tenant_id, reported_by) references users (tenant_id, id)
        on delete set null (reported_by)
);

create index if not exists event_feedback_tenant_detector_idx
    on event_feedback (tenant_id, detector, reported_at desc);
create index if not exists event_feedback_tenant_event_idx
    on event_feedback (tenant_id, event_id);

alter table event_feedback enable row level security;
alter table event_feedback force row level security;

create policy tenant_isolation on event_feedback
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on event_feedback to dlp_app, dlp_system;
