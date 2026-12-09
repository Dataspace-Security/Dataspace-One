-- PRD 32: VDI desktops and cloud instances.
--
-- instance_kind says what the agent found itself on: '' (a machine of its
-- own), 'vdi' or 'cloud'. instance_pool names the VDI pool, non_persistent
-- that the desktop is reset each session. auto_retired marks a VDI or cloud
-- device the stale-instance sweep retired: it stops counting against the
-- licence, and unlike a device an administrator retired it may enrol again
-- when the slot or instance comes back.
alter table devices
    add column instance_kind text not null default ''
        check (instance_kind in ('', 'vdi', 'cloud')),
    add column instance_pool text not null default ''
        check (char_length(instance_pool) <= 100),
    add column non_persistent boolean not null default false,
    add column auto_retired boolean not null default false;

create index devices_stale_instances on devices (tenant_id, last_seen_at)
    where instance_kind <> '' and retired_at is null;

-- How long a VDI desktop or cloud instance may be silent before it is
-- retired automatically. A week by default; 0 turns the sweep off.
alter table coverage_settings
    add column instance_stale_days integer not null default 7
        check (instance_stale_days between 0 and 365);
