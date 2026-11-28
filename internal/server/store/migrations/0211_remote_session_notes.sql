-- 0211: technician notes on a remote session (gaps-p8, GB8).
--
-- "What you found and what you changed": the technician writes it on the
-- session page. Each save is a new row -- notes are a log, never edited -- and
-- each save is also written to the audit log by the API. The person at the
-- device never sees them.

create table if not exists remote_session_notes (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    session_id   uuid not null,
    author_id    uuid,
    -- Copied, so the note still says who after the account is removed.
    author_email text not null,
    body         text not null
        constraint remote_session_notes_body_len check (char_length(body) between 1 and 2000),
    created_at   timestamptz not null default now(),

    foreign key (tenant_id, session_id) references remote_sessions (tenant_id, id) on delete cascade,
    foreign key (tenant_id, author_id) references users (tenant_id, id) on delete set null (author_id)
);

create index if not exists remote_session_notes_session_idx
    on remote_session_notes (tenant_id, session_id, created_at);

alter table remote_session_notes enable row level security;
alter table remote_session_notes force row level security;

drop policy if exists tenant_isolation on remote_session_notes;
create policy tenant_isolation on remote_session_notes
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

-- A log: written and read, never changed. Deleted only with the session.
grant select, insert on remote_session_notes to dlp_app, dlp_system;
