-- Exception requests: expiry, request settings, single-use grants and the
-- event a request came from (gaps-p3: GA10, GA11, GA19).
--
-- GA10. A request nobody decides no longer waits forever. Each request gets
-- an expires_at when it is filed (requested_at + the tenant's expiry window,
-- 48 hours unless an owner changed it), and the request sweep
-- (maintenance.RunRequestExpirySweep) moves a pending request past it to
-- 'expired'. The operation it asked about stays held: an agent that hears
-- "expired" treats it like any status that is not "approved".
--
-- GA11. "Approve once": a grant valid for one matching operation within 24
-- hours. The device consumes it on first use (internal/agent/exceptions);
-- once marks the grant, and granted_once marks the decision so the console
-- can say "Approved once" rather than "Approved for 1 day".
--
-- GA19. event_id is the agent's id for the event recorded when the person
-- was stopped (protocol.Event.EventID), sent with an exception request. The
-- console's context -- file, size, detections, label, risk, incident -- is
-- read from that event on the same device, never copied here, so a request
-- never claims more than the event says.

alter table approval_requests
    drop constraint approval_requests_status_chk,
    add constraint approval_requests_status_chk
        check (status in ('pending', 'approved', 'denied', 'expired'));

alter table approval_requests
    add column if not exists expires_at timestamptz,
    add column if not exists granted_once boolean not null default false,
    add column if not exists event_id text
        constraint approval_requests_event_id_len check (event_id is null or length(event_id) <= 64);

-- Requests already pending when this ships get the default window from now,
-- not from when they were filed: an upgrade must not expire a queue at once.
-- A data migration runs as dlp_migrate with no tenant bound, so RLS is off
-- for the table for this transaction only (the 0021 pattern); ALTER TABLE is
-- transactional, so a failure re-enables it with everything else.
alter table approval_requests disable row level security;
update approval_requests
set expires_at = now() + interval '48 hours'
where status = 'pending' and expires_at is null;
alter table approval_requests enable row level security;

-- The sweep's work list: pending requests by expiry, across tenants.
create index if not exists approval_requests_expiry_idx
    on approval_requests (expires_at)
    where status = 'pending';

-- One row per tenant; absent means the defaults.
create table if not exists approval_request_settings (
    tenant_id     uuid primary key references tenants (id) on delete cascade,
    expiry_hours  integer not null default 48
        constraint approval_request_settings_expiry_chk check (expiry_hours between 1 and 720),
    -- Built-in roles that may decide requests. Each must already hold
    -- approval.decide (owner, admin, analyst); this only narrows who does.
    decider_roles text[] not null default array['owner', 'admin', 'analyst']
        constraint approval_request_settings_roles_chk check (
            cardinality(decider_roles) between 1 and 3
            and decider_roles <@ array['owner', 'admin', 'analyst']
        ),
    updated_by    uuid,
    updated_at    timestamptz not null default now()
);

alter table approval_request_settings enable row level security;
alter table approval_request_settings force row level security;

create policy tenant_isolation on approval_request_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on approval_request_settings to dlp_app, dlp_system;

-- expires_at is stamped on insert from the tenant's window, so every path
-- that files a request (approve verdicts, exception requests, any later one)
-- gets it without each insert having to remember. A refreshed retry of a
-- pending request (the dedupe upsert) keeps the window it started with.
create or replace function approval_requests_set_expiry() returns trigger
language plpgsql as $$
begin
    if new.expires_at is null and new.status = 'pending' then
        new.expires_at := new.requested_at + make_interval(hours => coalesce(
            (select s.expiry_hours from approval_request_settings s where s.tenant_id = new.tenant_id),
            48));
    end if;
    return new;
end $$;

drop trigger if exists approval_requests_set_expiry on approval_requests;
create trigger approval_requests_set_expiry
    before insert on approval_requests
    for each row execute function approval_requests_set_expiry();

-- Single-use grants. A once grant is a 24-hour time box ('1d') the device
-- stops honouring after the first operation it waives.
alter table exception_grants
    add column if not exists once boolean not null default false;
