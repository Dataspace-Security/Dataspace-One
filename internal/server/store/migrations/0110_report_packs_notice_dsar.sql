-- Proving control to a regulator, and employees' privacy rights.
--
-- 1. report_pack_schedules. A compliance report pack is one PDF per
--    framework: a cover page, a summary, and per control the status, the
--    (masked) evidence and the date range it was observed over. A schedule
--    produces them weekly, monthly or quarterly and either emails them to
--    the recipients it names or only keeps them for download.
--
--    next_run_at is the claim. The maintenance loop runs on every replica;
--    each one moves a due schedule's next_run_at forward in the same
--    statement that selects it (for update skip locked), so exactly one
--    replica produces a given run and the others see nothing due.
--
-- 2. report_packs. Every pack produced, on demand or by a schedule: who,
--    when, which framework and period, and the PDF itself, so the history
--    page can hand back the very document that was emailed. Append-only for
--    the app, the same as compliance_snapshots: a regulator's copy must not
--    be quietly regenerated with better numbers. Only the system role
--    deletes, when a pack passes its retention (ReportPackRetention).
--
-- 3. tenant_notice_settings. The employee transparency notice ("What DSS
--    ONE records on this device") served at /notice/<slug> without a
--    console account. Absent until an owner or administrator publishes it;
--    an unpublished tenant's slug serves the same generic notice as a slug
--    that does not exist, so the page is no oracle for which workspaces are
--    real.
--
-- 4. dsar_erasures. What a data-subject erasure did, keyed by a hash of the
--    identifier rather than the identifier itself: the person's address is
--    the very thing that was erased, and writing it into a new row would put
--    it straight back. The audit chain is never rewritten -- the erasure is
--    recorded beside it (and as a dsar.erase entry carrying the same hash),
--    so every row hash still verifies.

create table report_pack_schedules (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    name          text not null
        constraint report_pack_schedules_name_len check (char_length(name) between 1 and 120),
    -- Catalogue framework ids (internal/server/compliance). Checked by the
    -- API against the catalogue; here only that the list is sane.
    framework_ids text[] not null
        constraint report_pack_schedules_frameworks_chk
            check (cardinality(framework_ids) between 1 and 20),
    cadence       text not null
        constraint report_pack_schedules_cadence_chk check (cadence in ('weekly', 'monthly', 'quarterly')),
    delivery      text not null
        constraint report_pack_schedules_delivery_chk check (delivery in ('email', 'download')),
    recipients    text[] not null default '{}'
        constraint report_pack_schedules_recipients_chk check (cardinality(recipients) <= 20),
    enabled       boolean not null default true,
    next_run_at   timestamptz not null,
    last_run_at   timestamptz,
    last_error    text
        constraint report_pack_schedules_last_error_len check (last_error is null or char_length(last_error) <= 1000),
    created_by    uuid,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),

    constraint report_pack_schedules_email_needs_recipients
        check (delivery <> 'email' or cardinality(recipients) >= 1),
    unique (tenant_id, id),
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by)
);

create index report_pack_schedules_due_idx on report_pack_schedules (next_run_at)
    where enabled;

create table report_packs (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    framework_id  text not null
        constraint report_packs_framework_len check (char_length(framework_id) between 1 and 64),
    framework_name text not null default '',
    period_from   date not null,
    period_to     date not null,
    generated_at  timestamptz not null default now(),
    -- Null for a scheduled run; the schedule says who set it up.
    generated_by  uuid,
    schedule_id   uuid,
    trigger       text not null
        constraint report_packs_trigger_chk check (trigger in ('on_demand', 'scheduled')),
    -- The headline counts, so the history list needs no PDF parsing.
    total         integer not null default 0,
    satisfied     integer not null default 0,
    gaps          integer not null default 0,
    manual        integer not null default 0,
    unknown       integer not null default 0,
    pdf           bytea not null,
    sha256        bytea not null,
    emailed_to    text[] not null default '{}',
    email_error   text
        constraint report_packs_email_error_len check (email_error is null or char_length(email_error) <= 1000),

    constraint report_packs_period_chk check (period_from <= period_to),
    unique (tenant_id, id),
    foreign key (tenant_id, generated_by) references users (tenant_id, id) on delete set null (generated_by),
    foreign key (tenant_id, schedule_id) references report_pack_schedules (tenant_id, id) on delete set null (schedule_id)
);

create index report_packs_history_idx on report_packs (tenant_id, generated_at desc);

create table tenant_notice_settings (
    tenant_id     uuid primary key references tenants (id) on delete cascade,
    published     boolean not null default false,
    contact_email text
        constraint tenant_notice_contact_chk
            check (contact_email is null or (char_length(contact_email) <= 320 and contact_email ~ '^[^@\s]+@[^@\s]+$')),
    extra_text    text not null default ''
        constraint tenant_notice_extra_len check (char_length(extra_text) <= 1000),
    updated_by    uuid,
    updated_at    timestamptz not null default now()
);

create table dsar_erasures (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    -- sha256 of the lower-cased identifier, salted with the tenant id, so the
    -- same person erased in two workspaces does not share a value.
    subject_hash bytea not null,
    erased_at    timestamptz not null default now(),
    erased_by    uuid,
    counts       jsonb not null default '{}'
        constraint dsar_erasures_counts_chk check (jsonb_typeof(counts) = 'object'),

    unique (tenant_id, id),
    foreign key (tenant_id, erased_by) references users (tenant_id, id) on delete set null (erased_by)
);

create index dsar_erasures_subject_idx on dsar_erasures (tenant_id, subject_hash);

do $$
declare
    t text;
begin
    foreach t in array array['report_pack_schedules', 'report_packs', 'tenant_notice_settings', 'dsar_erasures']
        loop
            execute format('alter table %I enable row level security', t);
            execute format('alter table %I force row level security', t);
            execute format($p$
                create policy tenant_isolation on %I
                    using (tenant_id = app_current_tenant())
                    with check (tenant_id = app_current_tenant())
                $p$, t);
            execute format('grant select, insert, update, delete on %I to dlp_app, dlp_system', t);
        end loop;
end
$$;

-- A pack is a record of what was sent: the app may note where it was
-- emailed, never rewrite or delete one. Retention deletes as the system role.
revoke update, delete on report_packs from dlp_app;
grant update (emailed_to, email_error) on report_packs to dlp_app;

-- An erasure record is history in the same way.
revoke update, delete on dsar_erasures from dlp_app;

-- Erasure reaches the Phase 2-5 tables that name a person. Each already has
-- a table-wide update grant; the two columns erasure rewrites are restated so
-- a later revoke on the table cannot silently take erasure with it.
-- (adaptive_escalations rows are deleted on erasure rather than rewritten:
-- they are short-lived blocks keyed on the person, and two people's rows for
-- one policy cannot both become "[erased]" under its unique key.)
grant update (comment) on false_positive_reports to dlp_app;
grant update (detail) on device_tamper_reports to dlp_app;
