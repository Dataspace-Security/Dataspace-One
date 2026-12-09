-- 0451: the incident lifecycle of PRD 51.
--
-- The PRD's lifecycle is New -> Triaged -> Assigned -> Investigating ->
-- Escalated (optional) -> Resolved -> Closed, with Reopened returning a case
-- to Investigating. Before this the statuses were new, investigating, waiting
-- and resolved (0103).
--
-- # Statuses
--
-- Added: triaged (someone has looked and decided it is real work, nobody is
-- on it yet), escalated (handed up: to a manager, legal, the IR team) and
-- closed (resolved and finished with: the verdict is final and the case is
-- out of every queue). waiting stays -- it is "investigating, parked on
-- someone outside the team", which the PRD does not name and the product
-- already uses.
--
-- Assigned is not a status. It is the assigned_to field, as it always was:
-- an incident can be assigned while new, triaged, investigating, escalated or
-- waiting, and a status that duplicated the field would disagree with it the
-- first time someone unassigned a case without moving it. Assigning a new or
-- triaged incident still moves it to investigating (store.AssignIncident).
--
-- Which status may follow which is one table in Go
-- (store.incidentTransitions); this migration only widens the check.
--
-- # Closed keeps its verdict
--
-- closed_at / closed_by record the close. resolution, fp_detector and
-- fp_cause are kept through it: a false positive that is closed is still a
-- false positive, and its tuning note (the detector and cause the analyst
-- blamed) still feeds the tuning view.
--
-- # Reopened
--
-- A resolved or closed incident that returns to an open status -- because an
-- analyst reopened it, or because a new event or a SIEM alert matched it --
-- is reopened. reopen_count and last_reopened_at say so on the row, and the
-- history row for the transition is marked reopened.
--
-- # History
--
-- incident_status_history has one row per status change: from, to, who, why,
-- and whether it was a reopen. Written by a trigger rather than by each
-- writer, for the reason 0181 gives for rollout_moves: it covers every path
-- that changes a status -- the console, the bulk actions, the SIEM and SOAR
-- inbound path, ticket sync, ingest reopening a case -- including paths added
-- later. The actor is the signed-in person store.DB.InTenant binds
-- (app.actor_id / app.actor_email); app.incident_actor names a system actor
-- ("SIEM (splunk)", "ServiceNow") when there is no person; neither means the
-- product did it on its own (a new event reopening a case), and the row says
-- "system". app.incident_reason is the reason given, if any.
--
-- Append only: select and insert are granted, nothing else, like
-- incident_notes -- a history that can be edited is not a history.

alter table incidents drop constraint incidents_status_check;
alter table incidents add constraint incidents_status_check
    check (status in ('new', 'triaged', 'investigating', 'waiting', 'escalated', 'resolved', 'closed'));

alter table incidents add column if not exists reopen_count integer not null default 0;
alter table incidents add column if not exists last_reopened_at timestamptz;
alter table incidents add column if not exists closed_at timestamptz;
alter table incidents add column if not exists closed_by uuid;

create table if not exists incident_status_history (
    id           uuid        primary key default gen_random_uuid(),
    tenant_id    uuid        not null references tenants (id) on delete cascade,
    incident_id  uuid        not null,
    from_status  text        not null,
    to_status    text        not null,
    actor_id     uuid,
    -- Denormalised like incident_notes.author_email, so the row still says
    -- who after the account is gone. 'system' when nobody did it by hand.
    actor        text        not null,
    reason       text        not null default ''
        constraint incident_status_history_reason_check check (char_length(reason) <= 2000),
    reopened     boolean     not null default false,
    created_at   timestamptz not null default now(),

    foreign key (tenant_id, incident_id) references incidents (tenant_id, id) on delete cascade
);

create index if not exists incident_status_history_incident_idx
    on incident_status_history (tenant_id, incident_id, created_at);

alter table incident_status_history enable row level security;
alter table incident_status_history force row level security;

create policy tenant_isolation on incident_status_history
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert on incident_status_history to dlp_app, dlp_system;

create or replace function incident_record_status() returns trigger
language plpgsql
set search_path = public
as $$
declare
    v_actor_id uuid;
    v_actor    text;
    v_reason   text;
    v_reopened boolean;
begin
    if new.status is not distinct from old.status then
        return new;
    end if;

    v_reopened := old.status in ('resolved', 'closed')
              and new.status not in ('resolved', 'closed');
    if v_reopened then
        new.reopen_count     := old.reopen_count + 1;
        new.last_reopened_at := now();
        new.closed_at        := null;
        new.closed_by        := null;
    end if;

    v_actor_id := nullif(current_setting('app.actor_id', true), '')::uuid;
    v_actor    := coalesce(nullif(current_setting('app.incident_actor', true), ''),
                           nullif(current_setting('app.actor_email', true), ''),
                           'system');
    v_reason   := coalesce(current_setting('app.incident_reason', true), '');
    if v_reason = '' then
        -- A move nobody explained in words still has a cause the row can
        -- name: an owner was set, or new activity reopened the case.
        if old.assigned_to is distinct from new.assigned_to and new.assigned_to is not null then
            v_reason := 'assigned';
        elsif v_reopened and v_actor = 'system' then
            v_reason := 'new activity after the incident was ' || old.status;
        end if;
    end if;

    insert into incident_status_history (tenant_id, incident_id, from_status, to_status,
                                         actor_id, actor, reason, reopened)
    values (new.tenant_id, new.id, old.status, new.status,
            v_actor_id, left(v_actor, 320), left(v_reason, 2000), v_reopened);
    return new;
end
$$;

drop trigger if exists incident_record_status on incidents;
create trigger incident_record_status
    before update of status on incidents
    for each row execute function incident_record_status();
