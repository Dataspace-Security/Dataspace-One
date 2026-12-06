-- An interrupted installer with an unknown outcome is not safe to rerun.
alter table patch_targets add column retry_held boolean not null default false;
