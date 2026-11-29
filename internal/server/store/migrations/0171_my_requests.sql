-- An employee's own exception and approval requests: withdraw, add details.
--
-- # Withdrawn
--
-- A person who asked for an exception (or whose held upload is waiting on
-- an approver) can now take the request back from My activity. That is not
-- a denial -- nobody reviewed it -- so it gets its own status rather than
-- borrowing 'denied', which the agent would show as "Your request was
-- reviewed and denied". decided_at is set on withdrawal, so the agent's
-- status poll and the cross-replica fan-out (ApprovalsDecidedSince) see it
-- move on; decided_by is the person who withdrew it. The agent treats any
-- status other than approved/denied as neither, so the held operation stays
-- held until its cache entry ages out and the person can ask again.
--
-- The status check is rebuilt from whatever it says now, with 'withdrawn'
-- added, rather than restated from scratch: another change may have added a
-- status of its own (request expiry), and a fixed list here would quietly
-- drop it.

do $$
declare
    def text;
begin
    select pg_get_constraintdef(c.oid) into def
    from pg_constraint c
    where c.conrelid = 'approval_requests'::regclass
      and c.conname = 'approval_requests_status_chk';
    if def is null then
        raise exception 'approval_requests_status_chk is missing';
    end if;
    if position('withdrawn' in def) = 0 then
        execute 'alter table approval_requests drop constraint approval_requests_status_chk';
        execute 'alter table approval_requests add constraint approval_requests_status_chk '
            || replace(def, '''denied''::text', '''denied''::text, ''withdrawn''::text');
    end if;
end
$$;

-- My activity reads a person's own requests: actor_user is the address the
-- agent reported, matched exactly, the same rule /me/events uses.
create index if not exists approval_requests_actor_idx
    on approval_requests (tenant_id, actor_user, requested_at desc);

-- # Details
--
-- A note the requester adds after asking ("the auditor is Deloitte, the
-- file is the Q3 extract"). Append-only: what the approver read beside the
-- reason is not rewritten afterwards. The author is the account that wrote
-- it, kept as a user id -- an erased person's address is not copied here.
create table if not exists approval_request_details (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    approval_id uuid not null references approval_requests (id) on delete cascade,
    author_id   uuid,
    body        text not null
        constraint approval_request_details_body_len
            check (char_length(body) between 1 and 1000),
    created_at  timestamptz not null default now(),

    foreign key (tenant_id, author_id) references users (tenant_id, id) on delete set null (author_id)
);

create index if not exists approval_request_details_approval_idx
    on approval_request_details (tenant_id, approval_id, created_at);

alter table approval_request_details enable row level security;
alter table approval_request_details force row level security;

create policy tenant_isolation on approval_request_details
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

-- Append-only for the app; retention removes them with their request.
grant select, insert on approval_request_details to dlp_app;
grant select, insert, delete on approval_request_details to dlp_system;
