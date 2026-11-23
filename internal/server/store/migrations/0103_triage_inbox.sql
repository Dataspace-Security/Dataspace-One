-- Triage inbox: one page an analyst can clear a day's queue from.
--
-- Five things, all about incidents and what reaches them:
--
--   1. a fourth status, "waiting", for a case parked on someone outside the
--      security team (a manager, the data owner, IT);
--   2. what misfired when a case is closed as a false positive, so tuning
--      has something countable to work from;
--   3. free-form tags on incidents;
--   4. the subject's manager, as an identity provider reports it over SCIM,
--      and when an incident was escalated to them;
--   5. trusted activity: destinations whose events are still recorded but no
--      longer open incidents.

-- 1. Waiting on someone. Still open: every "status <> 'resolved'" count (the
-- SLA sweep, overdue, the workspace roll-up) keeps counting it, because a
-- case waiting on a reply has not been answered.
alter table incidents drop constraint incidents_status_check;
alter table incidents add constraint incidents_status_check
    check (status in ('new', 'investigating', 'waiting', 'resolved'));

-- 2. What misfired. Only meaningful on a false positive; the store clears
-- both whenever the resolution changes or the incident reopens.
--
-- fp_detector is the detector id the analyst blamed (one of the keys in the
-- events' matches), not a foreign key: built-in detectors have no row.
-- fp_cause is a closed set, so the tuning view can count it:
--   detector    -- the detector matched something that is not that data
--   destination -- the data was right but the destination is sanctioned
--   policy      -- the rule is broader than intended
--   other       -- none of the above
alter table incidents
    add column fp_detector text
        constraint incidents_fp_detector_check
            check (fp_detector is null or fp_detector ~ '^[a-z0-9][a-z0-9_.:-]{0,63}$'),
    add column fp_cause text
        constraint incidents_fp_cause_check
            check (fp_cause is null or fp_cause in ('detector', 'destination', 'policy', 'other')),
    add constraint incidents_fp_only_on_false_positive check (
        (fp_detector is null and fp_cause is null) or resolution = 'false_positive'
    );

-- 4b. When the subject's manager was last emailed about this incident, and
-- by whom. Kept on the incident so the preview can say "escalated 2h ago"
-- and refuse a double click; the audit log has every escalation.
alter table incidents
    add column manager_escalated_at timestamptz,
    add column manager_escalated_by uuid;
alter table incidents
    add constraint incidents_manager_escalated_by_fkey
    foreign key (tenant_id, manager_escalated_by) references users (tenant_id, id)
    on delete set null (manager_escalated_by);

-- 3. Tags. Lower-case, short, and per incident; the set of tags in use is
-- whatever the rows say, there is no separate catalogue to keep in step.
create table incident_tags (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    incident_id uuid not null,
    tag         text not null
        constraint incident_tags_tag_check check (tag ~ '^[a-z0-9][a-z0-9 _.:/-]{0,39}$'),
    created_by  uuid,
    created_at  timestamptz not null default now(),

    primary key (tenant_id, incident_id, tag),
    foreign key (tenant_id, incident_id) references incidents (tenant_id, id) on delete cascade,
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by)
);

create index incident_tags_tag_idx on incident_tags (tenant_id, tag);

alter table incident_tags enable row level security;
alter table incident_tags force row level security;

create policy tenant_isolation on incident_tags
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on incident_tags to dlp_app, dlp_system;

-- 4a. The manager an identity provider reports for an account, from the SCIM
-- enterprise extension (urn:ietf:params:scim:schemas:extension:enterprise:
-- 2.0:User, manager). Stored as an address because the manager frequently
-- has no console account, and an escalation is an email to them.
alter table users
    add column manager_email text
        constraint users_manager_email_check
            check (manager_email is null or (char_length(manager_email) <= 320 and manager_email ~ '^[^@\s]+@[^@\s]+$'));

-- 5. Trusted activity.
--
-- One row is "events to this destination (for this policy, or any policy)
-- are expected". Such an event is still stored in full -- the record of what
-- moved is not the analyst's to discard -- but it opens no incident and so
-- never reaches the queue. events_kept counts how many it has held back, so
-- an entry that silences thousands of events a day is visible as exactly
-- that.
--
-- The destination is either a host pattern (matched the way destination
-- domains are, "*.example.com" covering the bare domain too) or a
-- destination group's slug, whose host patterns are read at match time so
-- the entry follows the group as it is edited. Exactly one of the two.
--
-- Removal is soft (removed_at) so the entry, its count and who removed it
-- survive, and restoring it is one update. policy_id has no foreign key for
-- the reason approval_requests.policy_id has none: the entry must still say
-- which policy it was about after that policy is deleted.
create table trusted_activity (
    id                uuid primary key,
    tenant_id         uuid not null references tenants (id) on delete cascade,
    destination       text
        constraint trusted_activity_destination_check
            check (destination is null or destination ~ '^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'),
    destination_group text
        constraint trusted_activity_group_check
            check (destination_group is null or destination_group ~ '^[a-z][a-z0-9_-]{1,62}$'),
    policy_id         uuid,
    note              text
        constraint trusted_activity_note_check check (note is null or char_length(note) <= 500),
    events_kept       bigint not null default 0,
    last_kept_at      timestamptz,
    created_by        uuid,
    created_at        timestamptz not null default now(),
    removed_at        timestamptz,
    removed_by        uuid,

    constraint trusted_activity_one_destination check (
        (destination is null) <> (destination_group is null)
    ),
    unique (tenant_id, id),
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by),
    foreign key (tenant_id, removed_by) references users (tenant_id, id) on delete set null (removed_by)
);

-- One live entry per destination and policy scope.
create unique index trusted_activity_live_idx on trusted_activity (
    tenant_id,
    coalesce(destination, ''),
    coalesce(destination_group, ''),
    coalesce(policy_id, '00000000-0000-0000-0000-000000000000'::uuid)
) where removed_at is null;

alter table trusted_activity enable row level security;
alter table trusted_activity force row level security;

create policy tenant_isolation on trusted_activity
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on trusted_activity to dlp_app, dlp_system;
