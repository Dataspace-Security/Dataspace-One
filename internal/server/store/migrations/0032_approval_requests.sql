-- Remote approvals for the browser/AI-prompt channel.
--
-- An approve policy cannot hold the operation open the way justify does:
-- justify's answer comes back from the same extension request within the
-- browser host's own three-second budget, but an approve policy is asking a
-- different person, on their own schedule, and nothing on this channel -- let
-- alone the kernel shim's five-second fail-open deadline (ADR-0004) -- can be
-- stretched to cover that. So the agent denies the first attempt, files a
-- request here, and a retry of the identical content later either sails
-- through or is denied again, once someone has decided.
--
-- Scoped to the browser/AI-prompt channel only. USB, print, email, cloud_sync
-- and the kernel-mediated file channel have no synchronous caller to answer
-- and no safe way to ask one; see docs/POLICY_MODEL.md.
create table approval_requests (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    device_id    uuid not null,

    -- DedupeKey identifies the content being asked about -- the same hash the
    -- agent keys its own local cache on -- so a device retrying the same
    -- prompt while a decision is still pending finds the request already
    -- filed instead of piling up a duplicate for the approver to see.
    dedupe_key   text not null,
    channel      text not null,
    actor_user   text,
    message      text not null
        constraint approval_requests_message_len check (length(message) <= 2000),

    requested_at timestamptz not null default now(),
    status       text not null default 'pending'
        constraint approval_requests_status_chk check (status in ('pending', 'approved', 'denied')),
    decided_at   timestamptz,
    decided_by   uuid,
    note         text
        constraint approval_requests_note_len check (note is null or length(note) <= 2000),

    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade,
    foreign key (tenant_id, decided_by) references users (tenant_id, id) on delete set null (decided_by)
);

-- One pending request per (device, content): a retry while undecided
-- refreshes the existing row's requested_at rather than filing a second one.
-- Once decided, a later, genuinely new attempt with the same content is free
-- to file its own request -- an approval from an hour ago is not standing
-- permission forever.
create unique index approval_requests_pending_dedupe_idx
    on approval_requests (tenant_id, device_id, dedupe_key)
    where status = 'pending';

-- The console's queue: everything waiting on a decision, oldest first.
create index approval_requests_pending_idx
    on approval_requests (tenant_id, requested_at)
    where status = 'pending';

alter table approval_requests enable row level security;
alter table approval_requests force row level security;

create policy tenant_isolation on approval_requests
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on approval_requests to dlp_app, dlp_system;
