-- Migration 0326: per-message delivery log for email and SMS.

create table notification_deliveries (
    id             uuid primary key,
    tenant_id      uuid not null references tenants (id) on delete cascade,
    notification_id uuid references notifications (id) on delete set null,
    channel        text not null
        constraint notification_deliveries_channel_check check (channel in ('email', 'sms', 'webhook')),
    status         text not null default 'sent'
        constraint notification_deliveries_status_check check (status in ('sent', 'failed', 'bounced', 'retrying')),
    attempts       integer not null default 0,
    error          text,
    sent_at        timestamptz not null default now(),
    delivered_at   timestamptz,

    unique (tenant_id, id),
    foreign key (tenant_id, notification_id) references notifications (tenant_id, id) on delete cascade
);
create index notification_deliveries_tenant_idx on notification_deliveries (tenant_id, sent_at desc);
create index notification_deliveries_notification_idx on notification_deliveries (notification_id);

alter table notification_deliveries enable row level security;
alter table notification_deliveries force row level security;

create policy tenant_isolation on notification_deliveries
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on notification_deliveries to dlp_app, dlp_system;
