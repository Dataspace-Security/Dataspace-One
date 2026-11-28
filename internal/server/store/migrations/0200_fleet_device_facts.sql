-- Device facts (gaps-p7, GB4): what an agent reports about the machine it
-- runs on beyond its own health -- the person signed in at the console, the
-- primary local address, system-disk encryption and free space. One row per
-- device, replaced on each heartbeat that carries facts. No row means the
-- agent has never reported them (an older agent): the console says so
-- rather than showing a value.
--
-- primary_user keeps the last non-empty value: nobody being signed in at
-- the moment the agent looked does not mean the device has no user.
-- primary_user_at says when that value was last seen.

create table if not exists device_facts (
    tenant_id              uuid not null references tenants (id) on delete cascade,
    device_id              uuid not null,
    primary_user           text not null default ''
        constraint device_facts_user_len check (length(primary_user) <= 256),
    primary_user_at        timestamptz,
    ip_address             text not null default ''
        constraint device_facts_ip_len check (length(ip_address) <= 64),
    disk_encryption        text not null default ''
        constraint device_facts_encryption_check check (disk_encryption in ('', 'on', 'off')),
    disk_encryption_method text not null default ''
        constraint device_facts_method_len check (length(disk_encryption_method) <= 32),
    disk_free_bytes        bigint not null default 0 constraint device_facts_free_check check (disk_free_bytes >= 0),
    disk_total_bytes       bigint not null default 0 constraint device_facts_total_check check (disk_total_bytes >= 0),
    collected_at           timestamptz,
    reported_at            timestamptz not null default now(),

    primary key (tenant_id, device_id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

alter table device_facts enable row level security;
alter table device_facts force row level security;
drop policy if exists tenant_isolation on device_facts;
create policy tenant_isolation on device_facts
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on device_facts to dlp_app, dlp_system;
