-- PRD 38: seeing who a pseudonymised case is about takes two people.
--
-- Until now one analyst opening or assigning a case showed its user's real
-- name for good (0104, incidents.identity_revealed_*). With four-eyes on,
-- the name is shown only after one authorised member asks, giving a reason,
-- and a different authorised member approves -- and then only for a set
-- window. Both acts are audited. Assigning or opening a case no longer
-- reveals anything by itself.
--
-- 1. tenant_privacy_settings.reveal_four_eyes: null is the default, which is
--    on -- it only matters while pseudonyms are on, and the PRD asks for it
--    on whenever they are. An owner may switch it off, and that is audited.
--    reveal_window_hours is how long an approved reveal shows the name.
--
-- 2. identity_reveal_requests: one row per request. The two-person rule is
--    a CHECK as well as Go, so a bug in the handler cannot write a row in
--    which the requester approved themselves. One pending request per case.

alter table tenant_privacy_settings
    add column reveal_four_eyes boolean,
    add column reveal_window_hours integer not null default 24
        constraint tenant_privacy_reveal_window check (reveal_window_hours between 1 and 168);

create table identity_reveal_requests (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    incident_id   uuid not null,
    requested_by  uuid not null,
    reason        text not null
        constraint identity_reveal_reason_len check (length(reason) between 10 and 500),
    requested_at  timestamptz not null default now(),
    -- Until when the request may be approved; after that it is expired.
    expires_at    timestamptz not null,
    status        text not null default 'pending'
        constraint identity_reveal_status check (status in ('pending', 'approved', 'denied', 'cancelled', 'expired')),
    decided_by    uuid,
    decided_at    timestamptz,
    decision_note text
        constraint identity_reveal_note_len check (decision_note is null or length(decision_note) <= 500),
    -- Set on approval: the name is shown until then, and not after.
    reveal_until  timestamptz,

    unique (tenant_id, id),
    foreign key (tenant_id, incident_id) references incidents (tenant_id, id) on delete cascade,
    constraint identity_reveal_two_people check (decided_by is null or decided_by <> requested_by),
    constraint identity_reveal_approved_window check (status <> 'approved' or reveal_until is not null)
);

create unique index identity_reveal_one_pending
    on identity_reveal_requests (tenant_id, incident_id) where status = 'pending';
create index identity_reveal_by_incident
    on identity_reveal_requests (tenant_id, incident_id, requested_at desc);

alter table identity_reveal_requests enable row level security;
alter table identity_reveal_requests force row level security;

create policy tenant_isolation on identity_reveal_requests
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on identity_reveal_requests to dlp_app, dlp_system;
