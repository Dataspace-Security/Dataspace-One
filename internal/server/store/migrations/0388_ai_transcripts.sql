-- The workspace asks before prompt and response text is kept. Off until
-- it is turned on. The text lives apart from the event row, and a text
-- longer than 4096 bytes is not stored.

alter table tenants add column if not exists ai_transcript boolean not null default false;

create table ai_transcripts (
    tenant_id uuid not null references tenants (id) on delete cascade,
    event_id uuid not null,
    body text not null,
    primary key (tenant_id, event_id),
    constraint ai_transcripts_len check (char_length(body) between 1 and 4096)
);

alter table ai_transcripts enable row level security;
alter table ai_transcripts force row level security;

create policy tenant_isolation on ai_transcripts
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on ai_transcripts to dlp_app, dlp_system;
