-- 0551: the end-user self-service portal (PRD 40).
--
-- approval_requests (0032) are filed by the agent at the moment a person is
-- stopped, and are tied to that device and that event. The portal lets a
-- person ask ahead of time, from a browser, for the three things people most
-- often need: access to a USB device, an exception to a DLP rule, or a piece
-- of software. These are a different shape (no device event behind them, the
-- person types what they need), so they get their own table rather than
-- loosening approval_requests' columns.
--
-- requester_email is the signed-in account's address, copied from the
-- session, never from the request body: a person can only ever file or read
-- their own.

create table self_service_requests (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    kind            text not null
        constraint self_service_requests_kind_check check (kind in ('usb_access', 'dlp_exception', 'software')),
    requester_id    uuid not null,
    requester_email text not null,
    -- What is asked for, in the person's words: the USB device, the rule, the
    -- program. Bounded; never parsed.
    subject         text not null
        constraint self_service_requests_subject_len check (length(subject) between 1 and 200),
    justification   text not null
        constraint self_service_requests_justification_len check (length(justification) between 10 and 2000),
    -- One of the durations the portal offers; free text is refused by the API.
    duration        text not null default ''
        constraint self_service_requests_duration_check check (duration in ('', '1d', '7d', '30d', 'permanent')),
    device_id       uuid,
    policy_id       uuid,
    -- The end-user prompt this came from, when it was a deep link: the event's
    -- reference, so an approver can see what stopped the person.
    source_ref      text not null default ''
        constraint self_service_requests_source_len check (length(source_ref) <= 200),
    language        text not null default 'en'
        constraint self_service_requests_language_len check (length(language) <= 16),
    status          text not null default 'pending'
        constraint self_service_requests_status_check
            check (status in ('pending', 'approved', 'denied', 'withdrawn')),
    decided_by      uuid,
    decided_at      timestamptz,
    decision_note   text
        constraint self_service_requests_note_len check (decision_note is null or length(decision_note) <= 1000),
    created_at      timestamptz not null default now(),

    unique (tenant_id, id),
    -- Nobody decides their own request; the API checks this too.
    constraint self_service_requests_not_self check (decided_by is null or decided_by <> requester_id),
    foreign key (tenant_id, requester_id) references users (tenant_id, id) on delete cascade,
    foreign key (tenant_id, decided_by) references users (tenant_id, id) on delete set null (decided_by),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete set null (device_id),
    foreign key (tenant_id, policy_id) references policies (tenant_id, id) on delete set null (policy_id)
);
create index self_service_requests_mine_idx on self_service_requests (tenant_id, requester_id, created_at desc);
create index self_service_requests_queue_idx on self_service_requests (tenant_id, status, created_at desc);

alter table self_service_requests enable row level security;
alter table self_service_requests force row level security;
create policy tenant_isolation on self_service_requests
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update on self_service_requests to dlp_app;
grant select, insert, update, delete on self_service_requests to dlp_system;

-- Whether people see their own recent DLP events in the portal. On by
-- default: the transparency is the point. A workspace whose works council
-- asked otherwise can switch it off; the person still sees their requests.
create table self_service_settings (
    tenant_id        uuid primary key references tenants (id) on delete cascade,
    show_own_events  boolean not null default true,
    updated_by       uuid,
    updated_at       timestamptz not null default now(),
    foreign key (tenant_id, updated_by) references users (tenant_id, id) on delete set null (updated_by)
);
alter table self_service_settings enable row level security;
alter table self_service_settings force row level security;
create policy tenant_isolation on self_service_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on self_service_settings to dlp_app, dlp_system;
