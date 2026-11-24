-- The script library: tenant scripts with risk tiers, signed per-device runs,
-- and the detect/fix contract (Phase 8, IT operations).
--
--   scripts             a named library entry, single script or detect/fix
--                       pair; archived, never deleted, so run history keeps
--                       its subject.
--   script_versions     immutable versions. A run names the version it ran,
--                       and a high-tier approval names the version and the
--                       digest of its bodies, so what was approved is what
--                       runs.
--   script_settings     per tenant: whether a per-user install may run
--                       scripts at all (off by default), and how long run
--                       output is kept.
--   script_runs         who ran what, why, on which devices, and who
--                       approved it when the tier needed a second person.
--   script_run_targets  one row per device: the command that carried the
--                       signed job there, and the result. The output is
--                       here and only here (the command row's copy is
--                       cleared when the result lands) so the retention
--                       sweep has one place to clear it.
--
-- Running a script needs the script.run capability, switched on by an owner
-- in Security controls (0113); this migration does not add or read that
-- switch.
--
-- DSS ONE records policy events, not people. A script is never a way to
-- collect anything about employees -- no screenshots, keylogging, browsing
-- history or activity -- and the library refuses such content before it is
-- stored (internal/server/scripts/lint.go). Nothing here can make that a
-- database rule; it is said so the next reader knows it is one.
--
-- Tenant-scoped with FORCED per-tenant RLS, like every tenant table.

create table scripts (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    name            text not null
        constraint scripts_name_len check (length(btrim(name)) between 1 and 100),
    description     text not null default ''
        constraint scripts_description_len check (length(description) <= 1000),
    -- 'single' is one script; 'detect_fix' is a pair: detect exits 0 when
    -- compliant and 1 when the device needs fixing, and fix runs only then.
    kind            text not null
        constraint scripts_kind_check check (kind in ('single', 'detect_fix')),
    current_version integer not null default 1 check (current_version >= 1),
    -- The starter template it was added from, if any.
    template_key    text
        constraint scripts_template_key_len check (template_key is null or length(template_key) <= 64),
    created_by      uuid,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),
    archived_at     timestamptz,

    unique (tenant_id, id),
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by)
);
-- One live script per name; an archived one frees its name.
create unique index scripts_live_name_idx on scripts (tenant_id, lower(btrim(name))) where archived_at is null;

create table script_versions (
    tenant_id        uuid not null references tenants (id) on delete cascade,
    script_id        uuid not null,
    version          integer not null check (version >= 1),
    shell            text not null
        constraint script_versions_shell_check check (shell in ('powershell', 'bash', 'zsh')),
    -- read_only: inventory or a check. change: configuration or a service
    -- restart. high: install, delete or a network change.
    tier             text not null
        constraint script_versions_tier_check check (tier in ('read_only', 'change', 'high')),
    -- The script, or the detect half of a pair.
    body             text not null
        constraint script_versions_body_len check (length(body) between 1 and 65536),
    -- The fix half of a pair; null for a single script.
    fix_body         text
        constraint script_versions_fix_len check (fix_body is null or length(fix_body) between 1 and 65536),
    timeout_seconds  integer not null default 300
        constraint script_versions_timeout_check check (timeout_seconds between 5 and 3600),
    -- sha256 over shell, tier, body and fix body (internal/server/scripts.Digest).
    digest           text not null
        constraint script_versions_digest_len check (length(digest) = 64),
    note             text not null default ''
        constraint script_versions_note_len check (length(note) <= 500),
    created_by       uuid,
    created_by_email text not null default '',
    created_at       timestamptz not null default now(),

    primary key (tenant_id, script_id, version),
    foreign key (tenant_id, script_id) references scripts (tenant_id, id) on delete cascade,
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by)
);

create table script_settings (
    tenant_id             uuid primary key references tenants (id) on delete cascade,
    -- A per-user install runs as the person signed in, not a service
    -- account; it runs nothing unless the tenant says so.
    allow_user_installs   boolean not null default false,
    output_retention_days integer not null default 30
        constraint script_settings_retention_check check (output_retention_days between 1 and 365),
    updated_by            uuid,
    updated_at            timestamptz not null default now(),

    foreign key (tenant_id, updated_by) references users (tenant_id, id) on delete set null (updated_by)
);

create table script_runs (
    id                 uuid primary key,
    tenant_id          uuid not null references tenants (id) on delete cascade,
    script_id          uuid not null,
    version            integer not null,
    script_name        text not null,
    kind               text not null
        constraint script_runs_kind_check check (kind in ('single', 'detect_fix')),
    shell              text not null,
    tier               text not null
        constraint script_runs_tier_check check (tier in ('read_only', 'change', 'high')),
    -- run: a single script. detect_fix: a pair, fix where detect says so.
    -- dry_run: detect only, nothing changed.
    mode               text not null
        constraint script_runs_mode_check check (mode in ('run', 'detect_fix', 'dry_run')),
    reason             text not null
        constraint script_runs_reason_len check (length(btrim(reason)) between 10 and 500),
    -- What was asked for, as asked; the targets below are what it resolved to.
    target_device_ids  uuid[] not null default '{}',
    target_group_ids   uuid[] not null default '{}',
    requested_by       uuid,
    requested_by_email text not null default '',
    -- Set when the tier needed a second person (change_approvals).
    approved_by        uuid,
    approved_by_email  text not null default '',
    change_approval_id uuid,
    -- Which feature started it: the console, or another server feature
    -- (patching's third-party detect/fix) calling the package.
    source             text not null default 'console'
        constraint script_runs_source_len check (length(source) between 1 and 40),
    created_at         timestamptz not null default now(),
    -- When the signed jobs stop being runnable.
    expires_at         timestamptz not null,

    unique (tenant_id, id),
    foreign key (tenant_id, script_id, version) references script_versions (tenant_id, script_id, version)
        on delete cascade,
    foreign key (tenant_id, requested_by) references users (tenant_id, id) on delete set null (requested_by),
    foreign key (tenant_id, approved_by) references users (tenant_id, id) on delete set null (approved_by)
);
create index script_runs_recent_idx on script_runs (tenant_id, created_at desc);
create index script_runs_script_idx on script_runs (tenant_id, script_id, created_at desc);

create table script_run_targets (
    tenant_id       uuid not null references tenants (id) on delete cascade,
    run_id          uuid not null,
    device_id       uuid not null,
    hostname        text not null default '',
    -- The device_commands row that carried the signed job. Null when the
    -- device was skipped and nothing was sent.
    command_id      uuid,
    outcome         text not null default 'queued'
        constraint script_run_targets_outcome_check check (outcome in (
            'queued',        -- sent, no answer yet
            'ok',            -- single script exited 0
            'failed',        -- single script exited non-zero
            'timed_out',     -- a step hit its timeout
            'compliant',     -- detect exited 0
            'would_fix',     -- dry run: detect exited 1
            'fixed',         -- detect exited 1 and fix exited 0
            'fix_failed',    -- detect exited 1 and fix did not exit 0
            'detect_failed', -- detect exited neither 0 nor 1
            'refused',       -- the agent refused the job (signature, expiry, per-user install, replay)
            'skipped',       -- not sent: a per-user install the tenant does not allow, or retired
            'expired'        -- never answered before the job expired
        )),
    -- Exit codes: detect's for a pair, the script's (or fix's) otherwise.
    detect_exit     integer,
    exit_code       integer,
    -- The protocol.ScriptResult, output included. Cleared by the retention
    -- sweep; the outcome and exit codes above stay.
    result          jsonb,
    truncated       boolean not null default false,
    error           text
        constraint script_run_targets_error_len check (error is null or length(error) <= 2000),
    duration_ms     bigint,
    created_at      timestamptz not null default now(),
    finished_at     timestamptz,
    output_purged_at timestamptz,

    primary key (tenant_id, run_id, device_id),
    foreign key (tenant_id, run_id) references script_runs (tenant_id, id) on delete cascade,
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);
create unique index script_run_targets_command_idx on script_run_targets (tenant_id, command_id)
    where command_id is not null;
create index script_run_targets_device_idx on script_run_targets (tenant_id, device_id, created_at desc);
-- The sweeps: what is still queued, and what still holds output.
create index script_run_targets_queued_idx on script_run_targets (created_at) where outcome = 'queued';
create index script_run_targets_output_idx on script_run_targets (finished_at) where result is not null;

do $$
declare
    t text;
begin
    foreach t in array array['scripts', 'script_versions', 'script_settings', 'script_runs', 'script_run_targets']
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

-- A high-tier run waits for a second person through change approvals, as
-- 'script.run.high'. Always two-person, so there is no mode to set and
-- change_approval_settings is not touched.
--
-- The action list is extended rather than restated: other migrations in this
-- phase extend the same constraint, and restating the list here would drop
-- whatever they added. The existing definition is read back and the new
-- action appended to its array.
do $$
declare
    def text;
begin
    select pg_get_constraintdef(c.oid) into def
    from pg_constraint c
    where c.conrelid = 'change_approvals'::regclass and c.conname = 'change_approvals_action_check';
    if def is null then
        raise exception 'change_approvals_action_check not found';
    end if;
    if position('''script.run.high''' in def) = 0 then
        if position('ARRAY[' in def) = 0 then
            raise exception 'unexpected change_approvals_action_check: %', def;
        end if;
        execute 'alter table change_approvals drop constraint change_approvals_action_check';
        execute 'alter table change_approvals add constraint change_approvals_action_check '
            || replace(def, 'ARRAY[', 'ARRAY[''script.run.high''::text, ');
    end if;
end $$;
