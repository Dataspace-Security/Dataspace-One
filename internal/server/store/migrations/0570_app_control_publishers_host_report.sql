-- App control, second step (PRD 12): publisher trust, allow lists, learning,
-- local administrator monitoring, portable and privileged launches, and the
-- host report that carries them (and, for servers, listening ports and
-- connections, used for dependency mapping, PRD 13).

-- Rules may now match who published a program, and may allow as well as
-- block (an allow list).
alter table app_control_rules drop constraint app_control_rules_match_check;
alter table app_control_rules add constraint app_control_rules_match_check
    check (match in ('sha256', 'path', 'name', 'publisher', 'thumbprint', 'team_id', 'package'));
alter table app_control_rules add column action text not null default 'block'
    constraint app_control_rules_action_check check (action in ('block', 'allow'));

-- A temporary authorization of a blocked application is an exception grant
-- on the app_launch channel, made by an administrator from the console.
alter table exception_grants drop constraint exception_grants_source_chk;
alter table exception_grants add constraint exception_grants_source_chk
    check (source in ('request', 'offline_code', 'app_control'));

-- The members of each device's administrator groups as last reported.
create table device_local_admins (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    device_id  uuid not null,
    account    text not null check (length(account) between 1 and 300),
    grp        text not null check (length(grp) <= 100),
    first_seen timestamptz not null default now(),
    last_seen  timestamptz not null default now(),
    primary key (tenant_id, device_id, account, grp),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

-- Every addition to and removal from those groups the server noticed
-- between two reports. The first report of a device is its baseline and
-- records no change.
create table local_admin_changes (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    device_id   uuid not null,
    account     text not null check (length(account) between 1 and 300),
    grp         text not null check (length(grp) <= 100),
    change      text not null check (change in ('added', 'removed')),
    observed_at timestamptz not null default now(),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);
create index local_admin_changes_recent on local_admin_changes (tenant_id, observed_at desc);

-- Program starts a device rolled up between reports: every program while
-- learning, privileged and portable launches always. One row per device,
-- kind, program and user, counted.
create table app_launch_observations (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    device_id  uuid not null,
    kind       text not null check (kind in ('learned', 'privileged', 'portable')),
    path       text not null check (length(path) between 1 and 1024),
    sha256     text not null default '' check (sha256 = '' or sha256 ~ '^[0-9a-f]{64}$'),
    publisher  text not null default '' check (length(publisher) <= 300),
    team_id    text not null default '' check (length(team_id) <= 40),
    package    text not null default '' check (length(package) <= 200),
    user_name  text not null default '' check (length(user_name) <= 300),
    parent     text not null default '' check (length(parent) <= 1024),
    launches   bigint not null default 0,
    first_seen timestamptz not null,
    last_seen  timestamptz not null,
    primary key (tenant_id, device_id, kind, path, sha256, user_name),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);
create index app_launch_observations_kind on app_launch_observations (tenant_id, kind, last_seen desc);

-- How app control acts on each device, as it last said (Rule 10: the console
-- shows "blocks before launch" only where that is true).
create table device_app_control_status (
    tenant_id          uuid not null references tenants (id) on delete cascade,
    device_id          uuid not null,
    method             text not null default 'none' check (method in ('exec_gate', 'terminate_after_launch', 'none')),
    native             jsonb,
    detail             text not null default '' check (length(detail) <= 2000),
    admins_reported_at timestamptz,
    reported_at        timestamptz not null default now(),
    primary key (tenant_id, device_id),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

-- A server's listening ports and the connections it opened, replaced on
-- each report (only devices tagged server are asked).
create table device_listeners (
    tenant_id uuid not null references tenants (id) on delete cascade,
    device_id uuid not null,
    port      integer not null check (port between 1 and 65535),
    address   text not null default '' check (length(address) <= 64),
    primary key (tenant_id, device_id, port, address),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);
create index device_listeners_port on device_listeners (tenant_id, port);

create table device_connections (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    device_id   uuid not null,
    remote_ip   text not null check (length(remote_ip) between 2 and 64),
    remote_port integer not null check (remote_port between 1 and 65535),
    seen_at     timestamptz not null default now(),
    primary key (tenant_id, device_id, remote_ip, remote_port),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade
);

do $$
declare t text;
begin
    foreach t in array array['device_local_admins', 'local_admin_changes', 'app_launch_observations',
                             'device_app_control_status', 'device_listeners', 'device_connections']
    loop
        execute format('alter table %I enable row level security', t);
        execute format('alter table %I force row level security', t);
        execute format('create policy tenant_isolation on %I using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant())', t);
        execute format('grant select, insert, update, delete on %I to dlp_app, dlp_system', t);
    end loop;
end $$;
