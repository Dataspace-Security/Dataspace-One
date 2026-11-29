-- Script runs by ring (gaps-p7, GB6): the rollout rings a run was asked to
-- target, as asked. Like target_device_ids and target_group_ids, this is the
-- request; the run's targets are what the rings resolved to when it started.
alter table script_runs add column if not exists target_rings smallint[] not null default '{}';
