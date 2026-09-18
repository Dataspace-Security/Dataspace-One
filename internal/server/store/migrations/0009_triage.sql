-- Incident triage: notes, and the record of who did what to an incident.
--
-- Until now an incident could only be resolved, and resolving it overwrote
-- assigned_to with whoever clicked the button -- so "who owns this" and "who
-- closed it" were the same column and the first fact was lost. An analyst
-- handing an investigation over, or an auditor asking who looked at a case in
-- March, had nothing to read.

alter table incidents add column resolved_by uuid;
alter table incidents add column resolved_at timestamptz;
alter table incidents
    add constraint incidents_resolved_by_fkey
    foreign key (tenant_id, resolved_by) references users (tenant_id, id) on delete set null;

alter table incidents
    add constraint incidents_assigned_to_fkey
    foreign key (tenant_id, assigned_to) references users (tenant_id, id) on delete set null;

-- Backfill: every incident already resolved was resolved by whoever is in
-- assigned_to, because that is what the old statement wrote. Moving it rather
-- than guessing keeps the existing records true.
update incidents set resolved_by = assigned_to, resolved_at = updated_at
where status = 'resolved' and assigned_to is not null;
update incidents set assigned_to = null where status = 'resolved';

-- An incident's written record.
--
-- Append-only by grant rather than by trigger: analysts add notes, nobody
-- edits or deletes them. An investigation note that can be rewritten after the
-- fact is worth nothing in the review it exists for.
create table incident_notes (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    incident_id uuid not null,
    author_id   uuid,
    -- Denormalised so a note still says who wrote it after the account is
    -- deleted. The foreign key goes to null; the name in the record does not.
    author_email text not null,
    body        text not null constraint incident_notes_body_check check (length(body) between 1 and 8000),
    created_at  timestamptz not null default now(),

    unique (tenant_id, id),
    foreign key (tenant_id, incident_id) references incidents (tenant_id, id) on delete cascade,
    foreign key (tenant_id, author_id) references users (tenant_id, id) on delete set null
);

create index incident_notes_incident_idx on incident_notes (tenant_id, incident_id, created_at);

alter table incident_notes enable row level security;
alter table incident_notes force row level security;

create policy tenant_isolation on incident_notes
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert on incident_notes to dlp_app, dlp_system;
