-- 0529: share links to produced report files (PRD 19, Reports).
--
-- The report-pack link pattern (0213, report_pack_links): only the SHA-256
-- of the token is stored, the token itself is shown once (or emailed), every
-- link expires within 30 days, can be revoked at once, and every download is
-- counted here and audited in the workspace that issued it.

create table saved_report_links (
    id               uuid primary key,
    tenant_id        uuid not null references tenants (id) on delete cascade,
    run_id           uuid not null,
    token_hash       bytea not null unique,
    -- Whom the link was emailed to, or the label the person sharing it gave.
    recipient        text not null
        constraint saved_report_links_recipient_len check (char_length(recipient) between 3 and 320),
    created_by       uuid,
    created_at       timestamptz not null default now(),
    expires_at       timestamptz not null,
    revoked_at       timestamptz,
    revoked_by       uuid,
    downloads        integer not null default 0,
    last_download_at timestamptz,

    constraint saved_report_links_expiry_chk check (expires_at > created_at),
    constraint saved_report_links_expiry_max check (expires_at <= created_at + interval '31 days'),
    unique (tenant_id, id),
    foreign key (tenant_id, run_id) references saved_report_runs (tenant_id, id) on delete cascade,
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null (created_by),
    foreign key (tenant_id, revoked_by) references users (tenant_id, id) on delete set null (revoked_by)
);

create index saved_report_links_run_idx on saved_report_links (tenant_id, run_id);

alter table saved_report_links enable row level security;
alter table saved_report_links force row level security;

create policy tenant_isolation on saved_report_links
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on saved_report_links to dlp_app, dlp_system;

-- The app records links, counts their use and revokes them; it never
-- rewrites or deletes one.
revoke update, delete on saved_report_links from dlp_app;
grant update (downloads, last_download_at, revoked_at, revoked_by) on saved_report_links to dlp_app;
