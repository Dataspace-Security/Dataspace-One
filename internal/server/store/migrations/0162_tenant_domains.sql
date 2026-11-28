-- Verified email domains (gaps-p3: GA1, GA8).
--
-- A workspace proves it controls an email domain by publishing a DNS TXT
-- record the server checks: "dssone-verification=<token>" at the domain
-- itself. Once verified:
--   * the domain counts as corporate (it is added to the workspace's
--     corporate domains, which every account rule compares against);
--   * the sign-in page can send someone who types an address at that domain
--     to the workspace's sign-in methods (GET /api/v1/auth/discover). That
--     answers by domain only, never by person.
--
-- A domain can be verified by at most one workspace: the partial unique index
-- below is global, not per tenant, so two workspaces can never both be where
-- acme.in signs in.

create table if not exists tenant_domains (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    domain       text not null
        constraint tenant_domains_domain_len check (length(domain) between 3 and 253),
    -- The value the TXT record must carry, without the prefix. Random, not a
    -- secret: it is published in public DNS by design.
    token        text not null
        constraint tenant_domains_token_len check (length(token) between 16 and 64),
    created_by   uuid,
    created_at   timestamptz not null default now(),
    verified_at  timestamptz,
    verified_by  uuid,
    -- The last check's outcome, for the console: what was found, or why not.
    last_checked_at timestamptz,
    last_error      text
        constraint tenant_domains_error_len check (last_error is null or length(last_error) <= 500),
    unique (tenant_id, domain),
    unique (tenant_id, id)
);

create unique index if not exists tenant_domains_verified_idx
    on tenant_domains (domain) where verified_at is not null;

alter table tenant_domains enable row level security;
alter table tenant_domains force row level security;

create policy tenant_isolation on tenant_domains
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on tenant_domains to dlp_app, dlp_system;
