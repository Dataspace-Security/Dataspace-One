-- First sight of a person on a channel or at a destination. Event retention
-- deletes the events this used to be counted from, which made "first use"
-- fire again. This row is not purged with events.

create table risk_first_seen (
    tenant_id uuid not null references tenants (id) on delete cascade,
    kind text not null,
    actor_user text not null,
    seen_key text not null,
    first_at timestamptz not null,
    primary key (tenant_id, kind, actor_user, seen_key),
    constraint risk_first_seen_kind check (kind in ('destination', 'channel'))
);

alter table risk_first_seen enable row level security;
alter table risk_first_seen force row level security;

create policy tenant_isolation on risk_first_seen
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert on risk_first_seen to dlp_app, dlp_system;

-- Seed from events still on hand, including the archive, so a deploy does not
-- treat every existing person as a first-time user.
insert into risk_first_seen (tenant_id, kind, actor_user, seen_key, first_at)
select tenant_id, 'destination', actor_user, destination_detail, min(occurred_at)
from (
    select tenant_id, actor_user, destination_detail, occurred_at from events
    where channel in ('browser_upload', 'ai_prompt', 'ai_response')
      and coalesce(actor_user, '') <> ''
      and coalesce(destination_detail, '') <> ''
    union all
    select tenant_id, actor_user, destination_detail, occurred_at from events_archive
    where channel in ('browser_upload', 'ai_prompt', 'ai_response')
      and coalesce(actor_user, '') <> ''
      and coalesce(destination_detail, '') <> ''
) seen
group by tenant_id, actor_user, destination_detail
on conflict do nothing;

insert into risk_first_seen (tenant_id, kind, actor_user, seen_key, first_at)
select tenant_id, 'channel', actor_user, channel, min(occurred_at)
from (
    select tenant_id, actor_user, channel, occurred_at from events
    where coalesce(actor_user, '') <> '' and coalesce(channel, '') <> ''
    union all
    select tenant_id, actor_user, channel, occurred_at from events_archive
    where coalesce(actor_user, '') <> '' and coalesce(channel, '') <> ''
) seen
group by tenant_id, actor_user, channel
on conflict do nothing;

