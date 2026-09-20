-- Pending operator commands, the mechanism docs/AGENT_PROTOCOL.md has named
-- since it was written ("GET /commands ... scan now, collect diagnostics,
-- update, uninstall") and nothing has ever implemented.
--
-- One row per command, created by an admin action, answered once by the
-- device it targets. Unlike discovery_findings and device_software, this is
-- neither an append-only log nor a replaced snapshot -- it is a short-lived
-- request/response pair, and the row's job is done once completed_at is set.
-- A retention sweep is the natural place to age these out; none exists yet,
-- and a live query the admin is watching times out in seconds, so an
-- unbounded table of completed commands is a later problem, not a v1 one.

create table device_commands (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    device_id    uuid not null,

    kind         text not null,
    payload      jsonb not null default '{}'::jsonb,

    created_at   timestamptz not null default now(),
    created_by   uuid, -- the admin user who issued it; null for a system-issued command

    completed_at timestamptz,
    result       jsonb,
    -- Set instead of result when the device could not answer -- an unknown
    -- table name, for instance. The two are mutually exclusive by
    -- construction: PostResult takes one or the other, never both.
    error        text,

    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

-- The agent's long-poll: "what is pending for me, created after the last one
-- I already answered". Partial on completed_at is null so the index stays
-- small as answered commands accumulate -- a completed row is never queried
-- by this path again.
create index device_commands_pending_idx
    on device_commands (tenant_id, device_id, created_at)
    where completed_at is null;

alter table device_commands enable row level security;
alter table device_commands force row level security;

create policy tenant_isolation on device_commands
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on device_commands to dlp_app, dlp_system;
