-- 0526: saved reports (PRD 19, Reports).
--
-- A saved report is either one of the built-in executive or operational
-- reports, kept under a name so it can be scheduled and shared, or a custom
-- report the builder made: a dataset from the server's allow-listed registry,
-- columns, typed filters, grouping and a chart (internal/server/reports). The
-- spec is data, never SQL: the server rebuilds the query from registered
-- column identifiers on every run, so a stored spec naming a column that no
-- longer exists fails validation instead of reaching the database.
--
-- Visibility: private (the owner alone), workspace (everyone in the workspace
-- who may read reports), or roles (the owner plus holders of one of the named
-- built-in or custom roles). Deleting the person who owns a report deletes
-- the report and, through the tables that hang off it, its schedules, files
-- and links.

create table saved_reports (
    id          uuid primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    owner_id    uuid not null,
    name        text not null
        constraint saved_reports_name_len check (char_length(btrim(name)) between 1 and 120),
    description text not null default ''
        constraint saved_reports_description_len check (char_length(description) <= 500),
    kind        text not null
        constraint saved_reports_kind_chk check (kind in ('builtin', 'custom')),
    builtin_id  text not null default '',
    spec        jsonb not null default '{}',
    visibility  text not null default 'private'
        constraint saved_reports_visibility_chk check (visibility in ('private', 'workspace', 'roles')),
    roles       text[] not null default '{}'
        constraint saved_reports_roles_len check (cardinality(roles) <= 10),
    created_at  timestamptz not null default now(),
    updated_at  timestamptz not null default now(),

    constraint saved_reports_builtin_chk check (kind <> 'builtin' or builtin_id <> ''),
    constraint saved_reports_roles_chk check (visibility <> 'roles' or cardinality(roles) >= 1),
    unique (tenant_id, id),
    foreign key (tenant_id, owner_id) references users (tenant_id, id) on delete cascade
);

create index saved_reports_tenant_idx on saved_reports (tenant_id, updated_at desc);

alter table saved_reports enable row level security;
alter table saved_reports force row level security;

create policy tenant_isolation on saved_reports
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on saved_reports to dlp_app, dlp_system;
