-- File integrity configuration and change detail (gaps-p7, GB7).
--
-- 1. fim_watch_paths: watched paths per device group (null = every device),
--    with the change kinds to report, whether a changed file is scanned for
--    sensitive data on the device, and an on/off switch. Turning a path off
--    stops new events; past ones are kept. Devices receive the paths that
--    apply to them in their signed ops document.
-- 2. fim_changes gains the detail an agent that knows these options sends
--    for the latest change in a group (hashes, modes, owner, sensitive-data
--    counts), the "permissions" kind, and a review state an administrator
--    sets. Older agents send none of it; the columns stay empty.

create table if not exists fim_watch_paths (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    device_group_id uuid,
    path            text not null constraint fim_watch_paths_path_len check (length(btrim(path)) between 1 and 1024),
    ops             text[] not null default '{created,modified,deleted,permissions}'
        constraint fim_watch_paths_ops_check
            check (ops <@ array['created', 'modified', 'deleted', 'permissions']::text[] and cardinality(ops) >= 1),
    scan_sensitive  boolean not null default false,
    enabled         boolean not null default true,
    created_by      uuid,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),

    unique (tenant_id, id),
    foreign key (tenant_id, device_group_id) references device_groups (tenant_id, id) on delete cascade
);
create unique index if not exists fim_watch_paths_unique_idx
    on fim_watch_paths (tenant_id, coalesce(device_group_id, '00000000-0000-0000-0000-000000000000'::uuid), path);

alter table fim_watch_paths enable row level security;
alter table fim_watch_paths force row level security;
drop policy if exists tenant_isolation on fim_watch_paths;
create policy tenant_isolation on fim_watch_paths
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on fim_watch_paths to dlp_app, dlp_system;

alter table fim_changes drop constraint if exists fim_changes_kind_check;
alter table fim_changes add constraint fim_changes_kind_check
    check (kind in ('changed', 'created', 'deleted', 'permissions'));

alter table fim_changes add column if not exists sha256_before text not null default '';
alter table fim_changes add column if not exists sha256_after  text not null default '';
alter table fim_changes add column if not exists mode_before   text not null default '';
alter table fim_changes add column if not exists mode_after    text not null default '';
alter table fim_changes add column if not exists owner         text not null default '';
alter table fim_changes add column if not exists matches       jsonb not null default '[]'::jsonb;
-- '' (nothing to review), needs_review (set when a change lands on a
-- security file or is a permissions change), reviewed.
alter table fim_changes add column if not exists review_state  text not null default '';
alter table fim_changes add column if not exists reviewed_by   uuid;
alter table fim_changes add column if not exists reviewed_by_email text not null default '';
alter table fim_changes add column if not exists reviewed_at   timestamptz;
alter table fim_changes drop constraint if exists fim_changes_review_check;
alter table fim_changes add constraint fim_changes_review_check
    check (review_state in ('', 'needs_review', 'reviewed'));
