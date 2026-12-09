-- 0523: automation workflows (PRD Part D item 18).
--
-- Playbooks (0111) answer "when an incident matches, tell someone". A
-- workflow is the wider thing the PRD asks for: a schedule or an event
-- (incident created or changed, a device coverage gap, a known-exploited
-- vulnerability, a failed patch install, an approval decided), conditions on
-- the event's fields, and actions from a fixed catalogue -- some of which
-- change devices. internal/server/automation (workflows*.go) is the engine;
-- this is what it keeps.
--
-- # Versions are immutable
--
-- Every save is a new row in automation_workflow_versions, and the app roles
-- may only select and insert there: what a run executed is what the version
-- row says, and a pre-authorisation is given to one version, never to
-- whatever the workflow later becomes. automation_workflows only points at
-- the current version and holds the on/off switch.
--
-- # Idempotency
--
-- Two unique indexes are the guarantee, not the code that checks first:
--
--   automation_runs (tenant_id, run_key): run_key is workflow, version and
--   the trigger's event (or the schedule's slot), so an event delivered
--   twice, or a schedule evaluated by two replicas, is one run.
--
--   automation_run_targets (tenant_id, idempotency_key): the key is run,
--   action and target. A target is claimed by inserting its row before the
--   action touches it, so a resumed or re-delivered run never acts on the
--   same target twice; a claim left "running" by a crash is reported as
--   interrupted, not repeated.
--
-- # Logs and pre-authorisations are append-only
--
-- automation_run_logs and automation_preauthorisations are select and insert
-- only, like incident_status_history: a log that can be edited is not a
-- log, and a pre-authorisation is withdrawn by saving a new version.

create table automation_workflows (
    id              uuid        primary key,
    tenant_id       uuid        not null references tenants (id) on delete cascade,
    name            text        not null
        constraint automation_workflows_name_len check (char_length(name) between 1 and 100),
    description     text        not null default ''
        constraint automation_workflows_description_len check (char_length(description) <= 1000),
    enabled         boolean     not null default false,
    current_version integer     not null default 1,
    -- The current version's trigger, denormalised so an event finds the
    -- workflows it starts with one indexed read.
    trigger         text        not null,
    -- When the switch was last turned on: a schedule does not fire for a
    -- slot before it, so enabling a workflow at 09:03 does not run its
    -- 09:00 slot.
    enabled_at      timestamptz,
    created_by      uuid,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, name),
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by)
);
create index automation_workflows_trigger_idx on automation_workflows (tenant_id, trigger) where enabled;

create table automation_workflow_versions (
    tenant_id    uuid        not null references tenants (id) on delete cascade,
    workflow_id  uuid        not null,
    version      integer     not null constraint automation_workflow_versions_version_check check (version >= 1),
    trigger      text        not null,
    -- The validated definition: trigger, conditions, actions (each with its
    -- risk level, typed params, target bound and, for R4, recovery plan) and
    -- stop conditions. Shape checked in Go (automation.ParseDefinition).
    definition   jsonb       not null
        constraint automation_workflow_versions_definition_object check (jsonb_typeof(definition) = 'object'),
    -- The author: separation of duties keeps them from approving or
    -- pre-authorising this version's R3 and R4 actions. Denormalised email
    -- so the record still says who after the account is gone.
    author_id    uuid,
    author_email text        not null default '',
    note         text        not null default ''
        constraint automation_workflow_versions_note_len check (char_length(note) <= 500),
    created_at   timestamptz not null default now(),

    primary key (tenant_id, workflow_id, version),
    foreign key (tenant_id, workflow_id) references automation_workflows (tenant_id, id) on delete cascade
);

create table automation_preauthorisations (
    id               uuid        primary key,
    tenant_id        uuid        not null references tenants (id) on delete cascade,
    workflow_id      uuid        not null,
    version          integer     not null,
    action_index     integer     not null constraint automation_preauth_index_check check (action_index >= 0),
    action           text        not null,
    -- Narrow by construction: one action of one version, up to this many
    -- targets per run. The R3 hard cap (automation.HardCap) is the ceiling.
    max_targets      integer     not null
        constraint automation_preauth_max_check check (max_targets between 1 and 50),
    granted_by       uuid        not null,
    granted_by_email text        not null default '',
    reason           text        not null
        constraint automation_preauth_reason_len check (char_length(reason) between 10 and 500),
    created_at       timestamptz not null default now(),

    unique (tenant_id, workflow_id, version, action_index),
    foreign key (tenant_id, workflow_id, version)
        references automation_workflow_versions (tenant_id, workflow_id, version) on delete cascade
);

create table automation_runs (
    id                  uuid        primary key,
    tenant_id           uuid        not null references tenants (id) on delete cascade,
    workflow_id         uuid        not null,
    version             integer     not null,
    run_key             text        not null
        constraint automation_runs_key_len check (char_length(run_key) between 1 and 300),
    trigger             text        not null,
    -- The trigger's fields as the event carried them, for conditions and
    -- for actions that act on "the device in the event".
    fields              jsonb       not null default '{}'::jsonb,
    -- A person, for a manual run; null for an event or a schedule.
    triggered_by        uuid,
    triggered_by_email  text        not null default '',
    status              text        not null default 'queued'
        constraint automation_runs_status_check check (status in
            ('queued', 'running', 'waiting_approval', 'succeeded', 'partial', 'failed',
             'stopped', 'refused', 'rejected')),
    -- The next action to run, so a run resumed after an approval carries on
    -- where it stopped.
    next_step           integer     not null default 0,
    -- One object per action: status, risk, targets, approval. Shape in Go
    -- (automation.StepState).
    steps               jsonb       not null default '[]'::jsonb
        constraint automation_runs_steps_array check (jsonb_typeof(steps) = 'array'),
    attempted           integer     not null default 0,
    failures            integer     not null default 0,
    stop_reason         text        not null default '',
    -- The approval this run is waiting on, when it is.
    approval_request_id uuid,
    -- A claim, so replicas split the queue rather than both working a run.
    claimed_until       timestamptz,
    created_at          timestamptz not null default now(),
    started_at          timestamptz,
    finished_at         timestamptz,

    unique (tenant_id, id),
    foreign key (tenant_id, workflow_id, version)
        references automation_workflow_versions (tenant_id, workflow_id, version) on delete cascade
);
-- The run-level idempotency key.
create unique index automation_runs_key_idx on automation_runs (tenant_id, run_key);
create unique index automation_runs_approval_idx on automation_runs (tenant_id, approval_request_id)
    where approval_request_id is not null;
create index automation_runs_due_idx on automation_runs (created_at) where status = 'queued';
create index automation_runs_recent_idx on automation_runs (tenant_id, workflow_id, created_at desc);

create table automation_run_targets (
    tenant_id       uuid        not null references tenants (id) on delete cascade,
    run_id          uuid        not null,
    step_index      integer     not null,
    target          text        not null,
    target_label    text        not null default '',
    idempotency_key text        not null
        constraint automation_run_targets_key_len check (char_length(idempotency_key) between 1 and 400),
    status          text        not null default 'running'
        constraint automation_run_targets_status_check check (status in ('running', 'succeeded', 'failed')),
    detail          text        not null default ''
        constraint automation_run_targets_detail_len check (char_length(detail) <= 2000),
    verified        boolean     not null default false,
    created_at      timestamptz not null default now(),
    finished_at     timestamptz,

    foreign key (tenant_id, run_id) references automation_runs (tenant_id, id) on delete cascade
);
-- The per action+target idempotency key.
create unique index automation_run_targets_key_idx on automation_run_targets (tenant_id, idempotency_key);
create index automation_run_targets_run_idx on automation_run_targets (tenant_id, run_id, step_index);

create table automation_run_logs (
    id          bigint      generated always as identity primary key,
    tenant_id   uuid        not null references tenants (id) on delete cascade,
    run_id      uuid        not null,
    step_index  integer,
    level       text        not null default 'info'
        constraint automation_run_logs_level_check check (level in ('info', 'warn', 'error')),
    message     text        not null
        constraint automation_run_logs_message_len check (char_length(message) <= 2000),
    at          timestamptz not null default now(),

    foreign key (tenant_id, run_id) references automation_runs (tenant_id, id) on delete cascade
);
create index automation_run_logs_run_idx on automation_run_logs (tenant_id, run_id, id);

do $$
declare
    t text;
begin
    foreach t in array array['automation_workflows', 'automation_workflow_versions',
                             'automation_preauthorisations', 'automation_runs',
                             'automation_run_targets', 'automation_run_logs']
    loop
        execute format('alter table %I enable row level security', t);
        execute format('alter table %I force row level security', t);
        execute format($p$
            create policy tenant_isolation on %I
                using (tenant_id = app_current_tenant())
                with check (tenant_id = app_current_tenant())
            $p$, t);
    end loop;
end $$;

grant select, insert, update, delete on automation_workflows, automation_runs, automation_run_targets
    to dlp_app, dlp_system;
-- Append-only: no update, no delete.
grant select, insert on automation_workflow_versions, automation_preauthorisations, automation_run_logs
    to dlp_app, dlp_system;
