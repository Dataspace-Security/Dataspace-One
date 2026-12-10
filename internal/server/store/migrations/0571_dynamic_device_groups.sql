-- Dynamic device groups (PRD 11): a group whose members are chosen by a rule
-- (OS, version, tag, site, department, hardware, installed software, health,
-- last seen) and re-evaluated when those change and every few minutes.
--
-- Membership is the same column a static group uses, devices.device_group_id,
-- so a dynamic group is usable everywhere a static one is -- policy bundle
-- scope, enrollment, maintenance windows, FIM watches, patch rings (which read
-- the group's name), reports -- without a second code path in any of them.
-- A device has one group. One placed in a static group by hand (or by its
-- enrollment token into a static group) stays there: a person decided that.
-- Every other device goes to the first dynamic group, by priority, whose
-- rule it matches, or to no group.
alter table device_groups add column kind text not null default 'static'
    constraint device_groups_kind_check check (kind in ('static', 'dynamic'));
alter table device_groups add column rule jsonb;
alter table device_groups add column priority integer not null default 100
    constraint device_groups_priority_check check (priority between 1 and 10000);
alter table device_groups add column evaluated_at timestamptz;
alter table device_groups add constraint device_groups_rule_check
    check ((kind = 'dynamic') = (rule is not null) and (rule is null or jsonb_typeof(rule) = 'object'));

-- Why a device is in its group: 'static' (a person or a token put it there),
-- 'dynamic' (a rule did), or null for a device in no group, or placed before
-- this migration (read as static when its group is static).
alter table devices add column group_source text
    constraint devices_group_source_check check (group_source in ('static', 'dynamic'));
-- Migrations bind no tenant, so under FORCE ROW LEVEL SECURITY the update
-- would see no rows (0021_triage_backfill_redo.sql explains). Row security
-- is off only inside this transaction.
alter table devices disable row level security;
update devices set group_source = 'static' where device_group_id is not null;
alter table devices enable row level security;
