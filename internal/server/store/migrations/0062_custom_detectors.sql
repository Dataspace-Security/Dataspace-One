-- An organisation's own detectors.
--
-- Every enterprise has data no vendor ships a detector for: deal code names,
-- internal customer-ID formats, a document marking. Until now only a
-- vendor-signed content pack could add a detector. A row here is one
-- detector an administrator defined -- a keyword list or a pattern, the
-- words that should sit near it, and the label a match raises content to --
-- compiled to a detection.PatternSpec and carried in the signed bundle as
-- "custom_<slug>". See internal/server/api/custom_detectors.go.

create table custom_detectors (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    slug            text not null
        constraint custom_detectors_slug_check check (slug ~ '^[a-z][a-z0-9_]{1,40}$'),
    name            text not null
        constraint custom_detectors_name_check check (char_length(name) between 1 and 80),
    -- Exactly one of keywords and pattern is used; the API enforces it.
    keywords        text[] not null default '{}',
    pattern         text not null default '',
    context         text[] not null default '{}',
    require_context boolean not null default false,
    label           text not null default ''
        constraint custom_detectors_label_check check (label in ('', 'CONFIDENTIAL', 'RESTRICTED')),

    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),
    created_by      uuid,

    unique (tenant_id, slug),
    -- See 0044_tenant_labels.sql for why the set-null names the column.
    foreign key (tenant_id, created_by) references users (tenant_id, id)
        on delete set null (created_by)
);

alter table custom_detectors enable row level security;
alter table custom_detectors force row level security;

create policy tenant_isolation on custom_detectors
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on custom_detectors to dlp_app, dlp_system;
