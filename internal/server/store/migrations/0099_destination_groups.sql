-- Named destination groups.
--
-- A group is a curated, maintained list of host patterns -- "GenAI services",
-- "personal webmail", a company allow-list of sanctioned destinations -- that
-- many policies reference by name. The list lives in one place; a rule that
-- names the group instead of ten hand-typed domains stays correct when the
-- list changes, because the group is expanded into the rule's destination
-- selector when the bundle is compiled (internal/server/bundle), and the next
-- publish carries the new list to every endpoint.
--
-- The group is stored as its own table; what the policy document carries is
-- the slug, in destination.groups. A stored document that later names a
-- deleted group expands to nothing from that group, the same fail-open stance
-- a deleted dataset takes.

create table destination_groups (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    -- The name the policy document carries. The closed vocabulary the server
    -- checks at save time is the tenant's own slugs.
    slug         text not null
        constraint destination_groups_slug_check check (slug ~ '^[a-z][a-z0-9_-]{1,62}$'),
    name         text not null
        constraint destination_groups_name_check check (char_length(name) between 1 and 80),
    -- Host patterns, matched the way destination.domains is (internal/policy):
    -- "*.example.com" matches every subdomain and the bare domain.
    domains      text[] not null default '{}',
    -- The type tag: the closed destination-kind vocabulary in
    -- policy.DestinationKinds. A group with no tag matches on its host
    -- patterns only; a tagged one ("personal", "external", ...) also matches
    -- destinations of that kind that report no host the patterns cover.
    -- "" means no tag. The check mirrors conditionNamesKnownVocabulary: a
    -- kind outside this set scores zero and matches no selector.
    kind         text not null default ''
        constraint destination_groups_kind_check
            check (kind in ('', 'removable', 'external', 'personal', 'printer', 'share', 'internal')),
    -- Whose account the destinations are: personal (personal Gmail, personal
    -- OneDrive), corporate (the tenant's own Workspace, its sanctioned drives)
    -- or mixed, when the group does not key on the account. The endpoint does
    -- not report which account is signed in -- personal Gmail and the company
    -- Workspace both arrive as a hostname -- so the distinction is modelled
    -- on the group, not on an event: the administrator curates which account
    -- owns each destination, and a policy that wants personal-only webmail
    -- names the personal group. Surface-only: it is shown in the console and
    -- travels to the endpoint with the rule, it changes no matching.
    account_kind text not null default 'mixed'
        constraint destination_groups_account_kind_check
            check (account_kind in ('personal', 'corporate', 'mixed')),

    created_at   timestamptz not null default now(),
    updated_at   timestamptz not null default now(),
    created_by   uuid,

    unique (tenant_id, slug),
    -- See 0044_tenant_labels.sql for why the set-null names the column.
    foreign key (tenant_id, created_by) references users (tenant_id, id)
        on delete set null (created_by)
);

alter table destination_groups enable row level security;
alter table destination_groups force row level security;

create policy tenant_isolation on destination_groups
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on destination_groups to dlp_app, dlp_system;
