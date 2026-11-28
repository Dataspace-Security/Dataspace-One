-- 0215: employee notice versions (gaps-p8, GC10).
--
-- tenant_notice_settings holds one mutable row: what the notice says now.
-- "v2 · published 12 Oct 2026" needs the history -- what employees were told,
-- and from when -- so every publish (the notice switched on, or its text or
-- contact changed while on) appends an immutable version here. The current
-- version is the highest number. Withdrawing the notice adds no version: the
-- last published text is still what people were last told.

create table if not exists notice_versions (
    tenant_id          uuid        not null references tenants (id) on delete cascade,
    version            integer     not null
        constraint notice_versions_version_check check (version >= 1),
    published_at       timestamptz not null default now(),
    published_by       uuid,
    published_by_email text        not null default '',
    contact_email      text        not null default ''
        constraint notice_versions_contact_len check (char_length(contact_email) <= 320),
    extra_text         text        not null default ''
        constraint notice_versions_text_len check (char_length(extra_text) <= 4000),

    primary key (tenant_id, version),
    foreign key (tenant_id, published_by) references users (tenant_id, id) on delete set null (published_by)
);

alter table notice_versions enable row level security;
alter table notice_versions force row level security;

drop policy if exists tenant_isolation on notice_versions;
create policy tenant_isolation on notice_versions
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

-- Immutable: a version is what people were told; it is never edited.
grant select, insert on notice_versions to dlp_app, dlp_system;
