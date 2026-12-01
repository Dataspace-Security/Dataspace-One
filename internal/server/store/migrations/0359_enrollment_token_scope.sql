-- Migration 0359: site constraint and multi-group assignment on enrollment tokens (E1, G-58).

alter table enrollment_tokens
    add column if not exists site text not null default '',
    add column if not exists device_group_ids uuid[] not null default '{}';
