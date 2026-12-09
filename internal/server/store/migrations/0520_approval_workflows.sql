-- 0520: the general approval workflow engine (PRD Part D item 17).
--
-- Until now approvals were two separate, fixed rules: the two-person rule
-- over a closed list of tenant actions (change_approvals, 0083) and the
-- endpoint requests a person files from a device (approval_requests). Both
-- keep their tables and their own checks. What this adds is one engine both
-- run through (internal/server/approvalflow), and which new request types
-- (temporary access, USB access, driver, firmware, ...) use directly:
--
--   approval_policies          the workspace's policy for one request type:
--                              sequential stages, each with approvers (role,
--                              group, department, person), any-of or all-of,
--                              an SLA with reminders and an escalation
--                              target, and whether an emergency override is
--                              allowed. No row means the default policy,
--                              which is exactly today's rule: one stage,
--                              one approval, by whoever the source flow
--                              already admits.
--   approval_policy_versions   every saved policy, append-only, so "which
--                              rule was in force" can always be answered.
--   approval_flow_requests     one row per request, whatever its source.
--                              The policy is copied onto the row when the
--                              request is filed: changing a policy never
--                              changes the rule for a request in flight.
--                              A resubmission is a new row that points at
--                              the one it replaces (previous_id), with the
--                              same root_id and the next version number.
--   approval_flow_events       the history: submitted, each stage approval,
--                              rejection with its reason, reminders,
--                              escalations, emergency overrides, completion.
--                              Append-only for the app roles.
--
-- users.department is new: an approver can be "anyone in Finance". It is
-- set by an administrator or by SCIM (the enterprise extension's
-- department), and is otherwise empty -- an empty department matches no
-- approver rule.

alter table users add column if not exists department text
    constraint users_department_len check (department is null or char_length(department) <= 200);

create table approval_policies (
    tenant_id       uuid        not null references tenants (id) on delete cascade,
    request_type    text        not null,
    version         integer     not null default 1,
    -- approvalflow.Policy as JSON. Validated in Go (approvalflow.Validate)
    -- before it is written; the engine refuses to run an invalid one.
    definition      jsonb       not null,
    updated_by      uuid,
    updated_at      timestamptz not null default now(),

    primary key (tenant_id, request_type),
    constraint approval_policies_type check (request_type in (
        'temporary_access', 'dlp_exception', 'usb_access', 'sensitive_data_transfer',
        'patch', 'driver', 'firmware', 'configuration_change', 'administrative_privilege',
        'automation_action'))
);

create table approval_policy_versions (
    tenant_id       uuid        not null references tenants (id) on delete cascade,
    request_type    text        not null,
    version         integer     not null,
    definition      jsonb       not null,
    created_by      uuid,
    created_at      timestamptz not null default now(),

    primary key (tenant_id, request_type, version)
);

create table approval_flow_requests (
    tenant_id         uuid        not null references tenants (id) on delete cascade,
    id                uuid        not null,
    request_type      text        not null
        constraint approval_flow_requests_type check (request_type in (
            'temporary_access', 'dlp_exception', 'usb_access', 'sensitive_data_transfer',
            'patch', 'driver', 'firmware', 'configuration_change', 'administrative_privilege',
            'automation_action')),
    title             text        not null
        constraint approval_flow_requests_title_len check (char_length(title) between 1 and 300),
    -- What is asked for, shown to approvers. Never secrets: the source flow
    -- keeps its own parameters on its own row.
    detail            jsonb       not null default '{}',
    reason            text        not null default ''
        constraint approval_flow_requests_reason_len check (char_length(reason) <= 2000),
    -- The person who asked. Null for an endpoint request, which is filed by
    -- a device on behalf of someone who may have no console account;
    -- requester_label then carries the name the device gave.
    requested_by      uuid,
    requester_label   text        not null default '',
    requested_at      timestamptz not null default now(),
    status            text        not null default 'pending'
        constraint approval_flow_requests_status check (status in (
            'pending', 'approved', 'rejected', 'cancelled', 'expired', 'emergency_approved')),
    -- Snapshot of the policy at filing (see above), and its version.
    policy            jsonb       not null,
    policy_version    integer     not null default 0,
    current_stage     integer     not null default 0,
    stage_entered_at  timestamptz not null default now(),
    last_reminder_at  timestamptz,
    -- The stage whose SLA lapsed and was escalated (-1: none yet).
    escalated_stage   integer     not null default -1,
    -- Where the request came from, and that flow's own row.
    source_kind       text        not null default 'native'
        constraint approval_flow_requests_source check (source_kind in (
            'native', 'change_approval', 'endpoint_request', 'automation')),
    source_id         uuid,
    -- Separation of duties beyond "not the requester": people who may not
    -- decide (an automation workflow's author and whoever triggered it).
    excluded_deciders uuid[]      not null default '{}',
    risk_level        text        not null default '',
    recovery_plan     text        not null default ''
        constraint approval_flow_requests_recovery_len check (char_length(recovery_plan) <= 4000),
    -- Resubmission chain.
    version           integer     not null default 1,
    previous_id       uuid,
    root_id           uuid        not null,
    -- The decision.
    decided_by        uuid,
    decided_at        timestamptz,
    rejection_reason  text        not null default ''
        constraint approval_flow_requests_rejection_len check (char_length(rejection_reason) <= 2000),
    -- Emergency override: who took it, when and why. While set, the next
    -- decision by that same person completes every remaining stage.
    emergency_by      uuid,
    emergency_at      timestamptz,
    emergency_reason  text        not null default '',
    expires_at        timestamptz,

    primary key (tenant_id, id),
    -- A rejection always says why.
    constraint approval_flow_requests_rejection_has_reason
        check (status <> 'rejected' or char_length(rejection_reason) > 0),
    -- Nobody decides their own request, in the schema as well as in Go.
    constraint approval_flow_requests_not_self
        check (decided_by is null or requested_by is null or decided_by <> requested_by)
);

-- One engine row per source row.
create unique index approval_flow_requests_source_idx
    on approval_flow_requests (tenant_id, source_kind, source_id) where source_id is not null;
create index approval_flow_requests_pending_idx
    on approval_flow_requests (tenant_id, requested_at desc) where status = 'pending';
create index approval_flow_requests_root_idx
    on approval_flow_requests (tenant_id, root_id, version);

create table approval_flow_events (
    tenant_id    uuid        not null references tenants (id) on delete cascade,
    id           uuid        not null,
    request_id   uuid        not null,
    at           timestamptz not null default now(),
    kind         text        not null
        constraint approval_flow_events_kind check (kind in (
            'submitted', 'stage_approved', 'stage_completed', 'approved', 'rejected',
            'cancelled', 'expired', 'reminder', 'sla_breached', 'escalated',
            'emergency', 'resubmitted')),
    stage        integer     not null default 0,
    actor_id     uuid,
    actor_email  text        not null default '',
    note         text        not null default ''
        constraint approval_flow_events_note_len check (char_length(note) <= 2000),
    detail       jsonb       not null default '{}',

    primary key (tenant_id, id),
    foreign key (tenant_id, request_id) references approval_flow_requests (tenant_id, id) on delete cascade
);

create index approval_flow_events_request_idx on approval_flow_events (tenant_id, request_id, at);

alter table approval_policies enable row level security;
alter table approval_policies force row level security;
create policy tenant_isolation on approval_policies
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

alter table approval_policy_versions enable row level security;
alter table approval_policy_versions force row level security;
create policy tenant_isolation on approval_policy_versions
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

alter table approval_flow_requests enable row level security;
alter table approval_flow_requests force row level security;
create policy tenant_isolation on approval_flow_requests
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

alter table approval_flow_events enable row level security;
alter table approval_flow_events force row level security;
create policy tenant_isolation on approval_flow_events
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on approval_policies to dlp_app, dlp_system;
grant select, insert on approval_policy_versions to dlp_app, dlp_system;
grant select, insert, update on approval_flow_requests to dlp_app, dlp_system;
grant select, insert on approval_flow_events to dlp_app, dlp_system;

-- The engine's notices. Same list as 0409 plus the four new kinds.
alter table notification_preferences drop constraint if exists notification_preferences_kind_check;
alter table notification_preferences add constraint notification_preferences_kind_check check (kind in (
    'incident.assigned', 'incident.critical', 'incident.high',
    'approval.requested', 'incident.overdue', 'incident.secret_match', 'rollout.halted',
    'enforcement.disabled', 'weekly.summary',
    'breakglass.activated', 'breakglass.ended', 'breakglass.requested',
    'device.coverage_gap', 'agent.tamper', 'adaptive.strict_repeat',
    'device.isolated', 'fim.changes', 'remote.unattended',
    'patch.kev', 'rollout.waiting', 'siem.delivery', 'member.joined',
    'change_approval.requested',
    'patch.lost_after_install', 'patch.package_blocked', 'patch.drifted', 'patch.drift_repair_suppressed',
    'patch.compromised_key', 'patch.signature_failure',
    'patch.install_failure', 'patch.health_check_failure', 'patch.rejected_bundle',
    'patch.out_of_support_build', 'patch.stale_acquisition', 'patch.stale_intel',
    'patch.expiring_cert', 'patch.expiring_exception', 'patch.waiting_approval',
    'patch.sign_in_flood', 'patch.recent_reset_approved',
    'dataset.dropped', 'audit.chain_broken', 'ingest.saturated',
    'enforcement.fail_open', 'enforcement.overloaded',
    'device.unmanaged_found',
    'approval.waiting', 'approval.reminder', 'approval.escalated', 'approval.emergency'
));
