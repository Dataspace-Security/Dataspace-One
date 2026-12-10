-- 0630: an approval carries out what was approved.
--
-- The self-service portal (0551) and the approval engine's own request types
-- (0520: USB access, temporary access, a DLP exception, a patch, a driver,
-- firmware, a configuration change, an administrative privilege) recorded a
-- decision and stopped there: an approved USB request granted no USB access.
-- Now the approval acts, through the feature that already does the thing --
-- an exception grant the device enforces, the patch approval path, a
-- catalogue install, a baseline remediation, a just-in-time grant -- and this
-- table is the record that it did, once.
--
-- One row per approved request: the primary key is what makes carrying it
-- out idempotent. A second attempt (a retry, a hook run twice) finds the
-- row and does nothing; a failed attempt may be retried, which moves the
-- same row back to running. target_ids name what was made (grant ids, a
-- deployment id, a JIT grant id), expires_at when it ends on its own.

create table approval_executions (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    source      text not null
        constraint approval_executions_source_check check (source in ('service_request', 'approval_flow')),
    source_id   uuid not null,
    -- What the approval does: the request's kind or type.
    action      text not null
        constraint approval_executions_action_len check (length(action) between 1 and 64),
    status      text not null default 'running'
        constraint approval_executions_status_check check (status in ('running', 'done', 'skipped', 'failed')),
    target_type text not null default ''
        constraint approval_executions_target_type_len check (length(target_type) <= 64),
    target_ids  text[] not null default '{}',
    -- Why it was skipped or failed, or what it did, in a sentence.
    message     text not null default ''
        constraint approval_executions_message_len check (length(message) <= 1000),
    expires_at  timestamptz,
    executed_by uuid,
    attempts    integer not null default 1,
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now(),

    primary key (tenant_id, source, source_id),
    foreign key (tenant_id, executed_by) references users (tenant_id, id) on delete set null (executed_by)
);

alter table approval_executions enable row level security;
alter table approval_executions force row level security;
create policy tenant_isolation on approval_executions
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update on approval_executions to dlp_app;
grant select, insert, update, delete on approval_executions to dlp_system;

-- An exception grant made because an approval said so (a portal request or
-- an engine request), rather than from a device's own exception request
-- (source 'request', which carries approval_id).
alter table exception_grants drop constraint exception_grants_source_chk;
alter table exception_grants add constraint exception_grants_source_chk
    check (source in ('request', 'offline_code', 'app_control', 'approval'));
