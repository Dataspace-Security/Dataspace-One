-- PRD P1: a dead-letter store for events the control plane refused.
--
-- A rejected event is acknowledged as rejected and the agent drops it, so
-- before this the only trace was a counter. Each refusal is now kept here --
-- the event as the agent sent it (bounded), the reason code and message --
-- for 30 days, so an administrator can see what was lost and why, and replay
-- it once the cause is fixed (a server that understands a new channel, a
-- clock put right). Tenant data, under the tenant's row security; at most
-- 10,000 rows per tenant, oldest dropped first.
create table dead_letter_events (
    id uuid primary key,
    tenant_id uuid not null references tenants (id) on delete cascade,
    device_id uuid not null,
    event_id text not null default '' check (char_length(event_id) <= 200),
    reason_code text not null check (char_length(reason_code) <= 64),
    message text not null default '' check (char_length(message) <= 1000),
    raw jsonb not null,
    received_at timestamptz not null,
    replay_count integer not null default 0,
    last_replay_at timestamptz
);
create index dead_letter_events_tenant on dead_letter_events (tenant_id, received_at desc);

alter table dead_letter_events enable row level security;
alter table dead_letter_events force row level security;
create policy tenant_isolation on dead_letter_events
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on dead_letter_events to dlp_app, dlp_system;
