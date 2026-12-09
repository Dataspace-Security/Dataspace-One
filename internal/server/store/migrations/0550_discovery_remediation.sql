-- 0550: discovery remediation (PRD 39).
--
-- Until now a discovery finding could be labelled, turned into a clean-up
-- task for its owner, or (once quarantined by a live verdict) released from
-- the vault. This adds remediation driven from the inventory itself:
--
--   1. remediation_settings: where "move to a secure location" moves a file on
--      each operating system, how long a move or quarantine can be undone, how
--      long an owner has to answer, and the most files one bulk run may touch.
--   2. remediation_batches: one bulk run over a filtered set of findings --
--      what was asked, by whom, why, and (for a delete) the change approval it
--      is waiting on.
--   3. remediation_actions: one action on one file, with the command that
--      carried it, what the device answered, and the undo window. This is the
--      per-finding history; it outlives the finding (finding_id is set null
--      when a later scan no longer sees the file, which is the point of most
--      remediations).
--   4. cleanup_tasks gains the owner workflow: a deadline, an escalation mark
--      and the owner's justification when they keep the file ("kept").
--   5. discovery.delete joins the change-approval actions: deleting a file is
--      never done on one person's say-so.

create table remediation_settings (
    tenant_id           uuid primary key references tenants (id) on delete cascade,
    -- Absolute folders on the device. The agent creates the folder, owner-only,
    -- the first time it moves a file there.
    move_dest_windows   text not null default 'C:\ProgramData\DSS One\Secure'
        constraint remediation_settings_win_len check (length(move_dest_windows) between 3 and 512),
    move_dest_macos     text not null default '/Library/Application Support/DSS One/Secure'
        constraint remediation_settings_mac_len check (length(move_dest_macos) between 2 and 512),
    move_dest_linux     text not null default '/var/lib/dssone/secure'
        constraint remediation_settings_linux_len check (length(move_dest_linux) between 2 and 512),
    undo_days           integer not null default 14
        constraint remediation_settings_undo_check check (undo_days between 1 and 90),
    owner_deadline_days integer not null default 7
        constraint remediation_settings_deadline_check check (owner_deadline_days between 1 and 60),
    max_bulk_targets    integer not null default 500
        constraint remediation_settings_max_check check (max_bulk_targets between 1 and 5000),
    updated_by          uuid,
    updated_at          timestamptz not null default now(),

    foreign key (tenant_id, updated_by) references users (tenant_id, id) on delete set null (updated_by)
);

alter table remediation_settings enable row level security;
alter table remediation_settings force row level security;
create policy tenant_isolation on remediation_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on remediation_settings to dlp_app, dlp_system;

create table remediation_batches (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    action        text not null
        constraint remediation_batches_action_check
            check (action in ('encrypt', 'label', 'move', 'quarantine', 'delete', 'notify_owner')),
    -- The filter as the console sent it, and how many files it matched when
    -- the run was asked for. A delete is re-planned on approval and refused
    -- if the set has grown.
    filter        jsonb not null default '{}'::jsonb,
    target_count  integer not null check (target_count >= 0),
    params        jsonb not null default '{}'::jsonb,
    reason        text not null
        constraint remediation_batches_reason_len check (length(reason) between 10 and 1000),
    status        text not null
        constraint remediation_batches_status_check
            check (status in ('pending_approval', 'dispatched', 'denied', 'cancelled')),
    approval_id   uuid,
    requested_by  uuid,
    created_at    timestamptz not null default now(),

    unique (tenant_id, id),
    foreign key (tenant_id, requested_by) references users (tenant_id, id) on delete set null (requested_by)
);
create unique index remediation_batches_approval_idx on remediation_batches (tenant_id, approval_id)
    where approval_id is not null;

alter table remediation_batches enable row level security;
alter table remediation_batches force row level security;
create policy tenant_isolation on remediation_batches
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update on remediation_batches to dlp_app;
grant select, insert, update, delete on remediation_batches to dlp_system;

create table remediation_actions (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    batch_id        uuid,
    -- Null once the finding left the inventory; device and path stay so the
    -- history still names the file.
    finding_id      uuid,
    device_id       uuid not null,
    path            text not null
        constraint remediation_actions_path_len check (length(path) <= 4096),
    -- What the finding was when the action was taken: the "before" side of
    -- the exposure report. Detector and dataset names, never values.
    label           text not null default '',
    data_types      text[] not null default '{}',
    action          text not null
        constraint remediation_actions_action_check
            check (action in ('encrypt', 'label', 'move', 'quarantine', 'delete', 'notify_owner')),
    params          jsonb not null default '{}'::jsonb,
    status          text not null
        constraint remediation_actions_status_check
            check (status in ('pending_approval', 'queued', 'done', 'failed', 'denied', 'cancelled',
                              'undo_queued', 'undone', 'undo_failed')),
    command_id      uuid,
    approval_id     uuid,
    cleanup_task_id uuid,
    -- What the device answered: where a moved or encrypted file now is, the
    -- vault entry of a quarantined one, or why it failed.
    result_path     text,
    quarantine_id   text,
    error           text
        constraint remediation_actions_error_len check (error is null or length(error) <= 2000),
    reason          text not null default '',
    requested_by    uuid,
    created_at      timestamptz not null default now(),
    completed_at    timestamptz,
    -- A move or quarantine can be put back until undo_until.
    undo_until      timestamptz,
    undo_command_id uuid,
    undone_at       timestamptz,
    undone_by       uuid,

    unique (tenant_id, id),
    foreign key (tenant_id, batch_id) references remediation_batches (tenant_id, id) on delete set null (batch_id),
    foreign key (tenant_id, finding_id) references discovery_findings (tenant_id, id) on delete set null (finding_id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade,
    foreign key (tenant_id, requested_by) references users (tenant_id, id) on delete set null (requested_by),
    foreign key (tenant_id, undone_by) references users (tenant_id, id) on delete set null (undone_by)
);
create index remediation_actions_file_idx on remediation_actions (tenant_id, device_id, path, created_at desc);
create index remediation_actions_finding_idx on remediation_actions (tenant_id, finding_id) where finding_id is not null;
create index remediation_actions_open_idx on remediation_actions (tenant_id, status)
    where status in ('queued', 'undo_queued', 'pending_approval');
create index remediation_actions_batch_idx on remediation_actions (tenant_id, batch_id) where batch_id is not null;

alter table remediation_actions enable row level security;
alter table remediation_actions force row level security;
create policy tenant_isolation on remediation_actions
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
-- History: the app may add and move rows on, never delete them.
grant select, insert, update on remediation_actions to dlp_app;
grant select, insert, update, delete on remediation_actions to dlp_system;

-- The owner workflow on clean-up tasks.
alter table cleanup_tasks add column deadline_at timestamptz;
alter table cleanup_tasks add column escalated_at timestamptz;
alter table cleanup_tasks add column justification text
    constraint cleanup_tasks_justification_len check (justification is null or length(justification) <= 1000);
alter table cleanup_tasks drop constraint cleanup_tasks_status_check;
alter table cleanup_tasks add constraint cleanup_tasks_status_check
    check (status in ('open', 'done', 'dismissed', 'kept'));
create index cleanup_tasks_deadline_idx on cleanup_tasks (tenant_id, deadline_at)
    where status = 'open' and escalated_at is null and deadline_at is not null;

-- discovery.delete, appended to both action checks the 0117 way.
do $$
declare
    def    text;
    tbl    text;
    cname  text;
begin
    foreach tbl in array array['change_approvals', 'change_approval_settings'] loop
        cname := tbl || '_action_check';
        select pg_get_constraintdef(c.oid) into def
        from pg_constraint c
        where c.conrelid = tbl::regclass and c.conname = cname;
        if def is null then
            raise exception '% not found', cname;
        end if;
        if position('discovery.delete' in def) = 0 then
            execute format('alter table %I drop constraint %I', tbl, cname);
            execute format('alter table %I add constraint %I ', tbl, cname)
                || replace(def, 'ARRAY[', 'ARRAY[' || quote_literal('discovery.delete') || '::text, ');
        end if;
    end loop;
end $$;
