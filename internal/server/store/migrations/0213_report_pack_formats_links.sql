-- 0213: report-pack formats, link delivery and file retention (gaps-p8, GC3).
--
-- 1. A pack is a PDF or a ZIP of CSV files carrying the same evidence, for
--    an auditor's own tools. report_packs.pdf keeps its name and holds the
--    file's bytes whatever the format; format says which.
--
-- 2. A schedule may deliver by link: each recipient is emailed a download
--    link that expires, instead of the file itself. report_pack_links keeps
--    a hash of each link's token (never the token), whom it was sent to,
--    when it stops working, and how often it was used. Every use is also an
--    audit entry.
--
-- 3. report_pack_settings: how long generated files are kept, and how long
--    an emailed link works. Absent means the defaults (three years, seven
--    days). The nightly pass deletes older files, except while a legal hold
--    is in force.

alter table report_packs
    add column if not exists format text not null default 'pdf';

alter table report_packs drop constraint if exists report_packs_format_chk;
alter table report_packs add constraint report_packs_format_chk
    check (format in ('pdf', 'csv_zip'));

alter table report_pack_schedules
    add column if not exists format text not null default 'pdf';

alter table report_pack_schedules drop constraint if exists report_pack_schedules_format_chk;
alter table report_pack_schedules add constraint report_pack_schedules_format_chk
    check (format in ('pdf', 'csv_zip'));

alter table report_pack_schedules drop constraint if exists report_pack_schedules_delivery_chk;
alter table report_pack_schedules add constraint report_pack_schedules_delivery_chk
    check (delivery in ('email', 'download', 'link'));

alter table report_pack_schedules drop constraint if exists report_pack_schedules_email_needs_recipients;
alter table report_pack_schedules add constraint report_pack_schedules_email_needs_recipients
    check (delivery not in ('email', 'link') or cardinality(recipients) >= 1);

create table report_pack_links (
    id            uuid primary key,
    tenant_id     uuid not null references tenants (id) on delete cascade,
    pack_id       uuid not null,
    -- sha256 of the token in the link. The token itself is only ever in the
    -- email.
    token_hash    bytea not null unique,
    recipient     text not null
        constraint report_pack_links_recipient_len check (char_length(recipient) between 3 and 320),
    created_at    timestamptz not null default now(),
    expires_at    timestamptz not null,
    downloads     integer not null default 0,
    last_download_at timestamptz,

    constraint report_pack_links_expiry_chk check (expires_at > created_at),
    unique (tenant_id, id),
    foreign key (tenant_id, pack_id) references report_packs (tenant_id, id) on delete cascade
);

create index report_pack_links_pack_idx on report_pack_links (tenant_id, pack_id);

create table report_pack_settings (
    tenant_id  uuid primary key references tenants (id) on delete cascade,
    keep_days  integer not null default 1095
        constraint report_pack_settings_keep_chk check (keep_days between 30 and 3650),
    link_days  integer not null default 7
        constraint report_pack_settings_link_chk check (link_days between 1 and 30),
    updated_by uuid,
    updated_at timestamptz not null default now(),

    foreign key (tenant_id, updated_by) references users (tenant_id, id) on delete set null (updated_by)
);

do $$
declare
    t text;
begin
    foreach t in array array['report_pack_links', 'report_pack_settings']
        loop
            execute format('alter table %I enable row level security', t);
            execute format('alter table %I force row level security', t);
            execute format($p$
                create policy tenant_isolation on %I
                    using (tenant_id = app_current_tenant())
                    with check (tenant_id = app_current_tenant())
                $p$, t);
            execute format('grant select, insert, update, delete on %I to dlp_app, dlp_system', t);
        end loop;
end
$$;

-- The app records links and counts their use; it never rewrites one.
revoke update, delete on report_pack_links from dlp_app;
grant update (downloads, last_download_at) on report_pack_links to dlp_app;
