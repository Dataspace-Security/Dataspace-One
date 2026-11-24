-- Native integrations and acting on findings.
--
-- Four pieces, one migration because each leans on the next:
--
--   1. Microsoft Sentinel as a SIEM destination kind. Events and incidents go
--      to a Log Analytics workspace through the Logs Ingestion API (a data
--      collection endpoint and rule). The Entra application's client secret
--      is the destination's existing secret_sealed; the non-secret half of
--      the setup (directory, application, rule, streams) is `config`.
--      Incidents need their own cursor beside the event one.
--
--   2. ServiceNow and Jira as ticketing destination kinds, beside the
--      generic webhook 0036_ticketing.sql shipped. A native destination
--      creates the record itself, so the external key comes back and is
--      stored on the incident (incident_tickets), and a poller reads the
--      record's state back so a ticket resolved there resolves or annotates
--      the incident here. The credential is secret_sealed again: ServiceNow
--      password or OAuth client secret, Jira Cloud API token, Jira Data
--      Center personal access token.
--
--   3. Response playbooks: tenant rules that run steps when an incident
--      opens or escalates, with a run history. The trigger is a small
--      outbox (incident_automation_queue) written by ingest and by the
--      escalation sweep and drained by one worker, so the steps -- which
--      call other people's services -- never run inside ingest.
--
--   4. Clean-up tasks from data-at-rest findings, addressed to the file's
--      owner, who confirms through a signed, expiring link that needs no
--      console account. The link key is per tenant and sealed.

-- 1. Sentinel ------------------------------------------------------------------

alter table siem_destinations drop constraint siem_destinations_kind_check;
alter table siem_destinations add constraint siem_destinations_kind_check
    check (kind in ('syslog_tcp', 'syslog_tls', 'webhook', 'splunk_hec', 'sentinel'));

alter table siem_destinations
    -- The non-secret settings a kind needs beyond its URL. '{}' for every
    -- kind before this one.
    add column config jsonb not null default '{}'::jsonb,
    -- The incident cursor, for kinds that also take incidents. Starts at now
    -- for the reason the event cursor does: a new destination does not
    -- replay history into a SOC's first minute.
    add column incident_cursor_at timestamptz not null default now(),
    add column incident_cursor_id uuid;

-- The forwarder reads a tenant's incidents in (updated_at, id) order.
create index incidents_forward_idx on incidents (tenant_id, updated_at, id);

-- 2. Native ticketing ----------------------------------------------------------

alter table ticketing_destinations
    add column kind text not null default 'webhook'
        constraint ticketing_destinations_kind_check
            check (kind in ('webhook', 'servicenow', 'jira_cloud', 'jira_dc')),
    -- Non-secret settings: ServiceNow auth mode, user name, client id and
    -- assignment group; Jira project key, issue type and account email.
    add column config jsonb not null default '{}'::jsonb,
    -- Open a record the moment an incident opens, for incidents at or above
    -- both floors. Separate from auto_file_ticket (0037), which files on SLA
    -- breach or the risk threshold.
    add column auto_create boolean not null default false,
    add column min_severity text not null default 'high'
        constraint ticketing_destinations_min_severity_check
            check (min_severity in ('low', 'medium', 'high', 'critical')),
    add column min_risk integer not null default 0
        constraint ticketing_destinations_min_risk_check check (min_risk between 0 and 100),
    -- What a record resolved on the far side does here: add a note to the
    -- incident, or resolve it (as resolve_as) and add the note.
    add column on_external_resolve text not null default 'annotate'
        constraint ticketing_destinations_on_resolve_check
            check (on_external_resolve in ('annotate', 'resolve')),
    add column resolve_as text not null default 'true_positive'
        constraint ticketing_destinations_resolve_as_check
            check (resolve_as in ('true_positive', 'false_positive', 'accepted_risk')),
    -- Health of the status poll, apart from the create health above it.
    add column last_sync_at timestamptz,
    add column last_sync_error text,
    add constraint ticketing_destinations_tenant_id_key unique (tenant_id, id);

-- One external record per incident per destination. The unique index is what
-- makes creation idempotent: an analyst's click, the destination's own
-- auto-create and a playbook step can all ask, and one record is made.
create table incident_tickets (
    id             uuid primary key,
    tenant_id      uuid not null references tenants (id) on delete cascade,
    incident_id    uuid not null,
    -- Null once the destination is deleted: the link to the record outlives
    -- the configuration that made it.
    destination_id uuid,
    destination_name text not null,
    kind           text not null
        constraint incident_tickets_kind_check check (kind in ('servicenow', 'jira_cloud', 'jira_dc')),
    -- Null until the far side has answered with one. A row with no key is a
    -- claim in progress or a failed attempt; see state.
    external_key   text
        constraint incident_tickets_key_len check (external_key is null or length(external_key) <= 200),
    external_id    text
        constraint incident_tickets_id_len check (external_id is null or length(external_id) <= 200),
    external_url   text
        constraint incident_tickets_url_len check (external_url is null or length(external_url) <= 2000),
    state          text not null default 'pending'
        constraint incident_tickets_state_check check (state in ('pending', 'open', 'failed', 'resolved')),
    -- The far side's own words for its state ("In Progress", "Resolved").
    external_status text
        constraint incident_tickets_status_len check (external_status is null or length(external_status) <= 200),
    last_error     text,
    source         text not null
        constraint incident_tickets_source_check check (source in ('analyst', 'auto', 'playbook', 'escalation')),
    created_by     uuid,
    created_at     timestamptz not null default now(),
    last_synced_at timestamptz,
    -- Set once, when a resolved record has been carried back to the incident.
    applied_at     timestamptz,

    unique (tenant_id, id),
    foreign key (tenant_id, incident_id) references incidents (tenant_id, id) on delete cascade,
    foreign key (tenant_id, destination_id) references ticketing_destinations (tenant_id, id)
        on delete set null (destination_id),
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by)
);
create unique index incident_tickets_once_idx
    on incident_tickets (tenant_id, incident_id, destination_id) where destination_id is not null;
create index incident_tickets_sync_idx
    on incident_tickets (destination_id, last_synced_at nulls first) where state = 'open';

-- 3. Playbooks -----------------------------------------------------------------

create table playbooks (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    name        text not null
        constraint playbooks_name_len check (length(name) between 1 and 100),
    enabled     boolean not null default true,
    -- When it runs: on an incident opening (or reopening), on escalation
    -- (SLA breach or the risk threshold), or both.
    triggers    text[] not null default '{opened}'
        constraint playbooks_triggers_check check (
            cardinality(triggers) between 1 and 2 and triggers <@ array['opened', 'escalated']),
    -- Conditions, all of which must hold. Null or empty means any.
    min_severity text
        constraint playbooks_min_severity_check
            check (min_severity is null or min_severity in ('low', 'medium', 'high', 'critical')),
    min_risk    integer
        constraint playbooks_min_risk_check check (min_risk is null or min_risk between 0 and 100),
    policy_ids  uuid[] not null default '{}',
    channels    text[] not null default '{}',
    -- [{"type": "notify" | "ticket" | "webhook" | "assign" | "tag", ...}],
    -- validated in Go where the error can name the step.
    steps       jsonb not null default '[]'::jsonb
        constraint playbooks_steps_array check (jsonb_typeof(steps) = 'array'),
    created_at  timestamptz not null default now(),
    created_by  uuid,
    updated_at  timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, name),
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by)
);

-- One run per playbook per incident per trigger occurrence. The unique key is
-- the idempotency: a second worker, or a retried queue row, finds the run
-- already claimed and does nothing.
create table playbook_runs (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    playbook_id  uuid not null,
    playbook_name text not null,
    incident_id  uuid not null,
    trigger      text not null
        constraint playbook_runs_trigger_check check (trigger in ('opened', 'escalated')),
    trigger_key  text not null,
    status       text not null default 'running'
        constraint playbook_runs_status_check check (status in ('running', 'ok', 'partial', 'failed')),
    -- [{"type", "ok", "detail"}], one per step, in order.
    results      jsonb not null default '[]'::jsonb,
    started_at   timestamptz not null default now(),
    finished_at  timestamptz,

    unique (tenant_id, id),
    unique (tenant_id, playbook_id, incident_id, trigger_key),
    foreign key (tenant_id, playbook_id) references playbooks (tenant_id, id) on delete cascade,
    foreign key (tenant_id, incident_id) references incidents (tenant_id, id) on delete cascade
);
create index playbook_runs_recent_idx on playbook_runs (tenant_id, started_at desc);

-- The outbox. Written by ingest when an incident opens or reopens and by the
-- escalation sweep when one escalates; drained by internal/server/automation.
-- A row is deleted once handled: playbook_runs and incident_tickets are the
-- record, this is only the work list.
create table incident_automation_queue (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    incident_id  uuid not null,
    trigger      text not null
        constraint incident_automation_queue_trigger_check check (trigger in ('opened', 'escalated')),
    trigger_key  text not null,
    created_at   timestamptz not null default now(),
    -- A claim, so two replicas split the queue rather than both working it.
    claimed_until timestamptz,
    attempts     integer not null default 0,
    last_error   text,

    unique (tenant_id, id),
    unique (tenant_id, incident_id, trigger_key),
    foreign key (tenant_id, incident_id) references incidents (tenant_id, id) on delete cascade
);
create index incident_automation_queue_due_idx on incident_automation_queue (created_at);

-- 4. Clean-up tasks ------------------------------------------------------------

create table cleanup_tasks (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    -- Null once the file has left the inventory (a later scan no longer saw
    -- it), which is also how a task closes on its own.
    finding_id   uuid,
    device_id    uuid not null,
    hostname     text not null default '',
    path         text not null
        constraint cleanup_tasks_path_len check (length(path) <= 4096),
    -- Detector and dataset names, never values.
    data_types   text[] not null default '{}',
    label        text not null default '',
    action       text not null
        constraint cleanup_tasks_action_check check (action in ('delete', 'move', 'encrypt')),
    status       text not null default 'open'
        constraint cleanup_tasks_status_check check (status in ('open', 'done', 'dismissed')),
    -- Who the file belongs to, as the device reported them, and the account
    -- that matched (internal/server/store.AccountForUserRef). owner_email is
    -- null when nobody matched; the task is then the console's alone.
    owner_ref    text not null default '',
    owner_email  text,
    notified_at  timestamptz,
    notify_error text,
    -- Rotated whenever a link is sent, so only the newest link works.
    link_nonce   bytea not null,
    note         text
        constraint cleanup_tasks_note_len check (note is null or length(note) <= 1000),
    resolved_at  timestamptz,
    resolved_by  uuid,
    resolved_via text
        constraint cleanup_tasks_resolved_via_check
            check (resolved_via is null or resolved_via in ('owner', 'console', 'rescan')),
    created_at   timestamptz not null default now(),
    created_by   uuid,

    unique (tenant_id, id),
    foreign key (tenant_id, finding_id) references discovery_findings (tenant_id, id)
        on delete set null (finding_id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade,
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by),
    foreign key (tenant_id, resolved_by) references users (tenant_id, id) on delete set null (resolved_by)
);
-- One open task per file.
create unique index cleanup_tasks_open_idx on cleanup_tasks (tenant_id, device_id, path) where status = 'open';
create index cleanup_tasks_recent_idx on cleanup_tasks (tenant_id, status, created_at desc);

-- The key the owner links are signed with: random, per tenant, sealed under
-- the deployment key. Listed in store/sealed.go so a KEK rotation carries it.
create table cleanup_link_keys (
    tenant_id  uuid primary key references tenants (id) on delete cascade,
    key_sealed bytea not null,
    created_at timestamptz not null default now()
);

do $$
declare
    t text;
begin
    foreach t in array array['incident_tickets', 'playbooks', 'playbook_runs',
                             'incident_automation_queue', 'cleanup_tasks', 'cleanup_link_keys']
    loop
        execute format('alter table %I enable row level security', t);
        execute format('alter table %I force row level security', t);
        execute format($p$
            create policy tenant_isolation on %I
                using (tenant_id = app_current_tenant())
                with check (tenant_id = app_current_tenant())
            $p$, t);
        execute format('grant select, insert, update, delete on %I to dlp_app, dlp_system', t);
    end loop;
end $$;
