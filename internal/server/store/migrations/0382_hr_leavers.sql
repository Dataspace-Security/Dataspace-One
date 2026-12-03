-- One leaving-list read per workspace, and the email addresses the last
-- successful read returned. The token is sealed. A failed read keeps the
-- previous addresses. This is not a directory of users, and it is not a
-- write back to an identity provider.

create table hr_source (
    tenant_id uuid primary key references tenants (id) on delete cascade,
    base_url text not null,
    token_sealed bytea not null,
    connected_at timestamptz not null,
    last_read_at timestamptz,
    last_error text not null default '',
    read_count integer not null default 0
);

alter table hr_source enable row level security;
alter table hr_source force row level security;

create policy tenant_isolation on hr_source
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on hr_source to dlp_app, dlp_system;

create table hr_emails (
    tenant_id uuid not null references tenants (id) on delete cascade,
    email text not null,
    read_at timestamptz not null,
    primary key (tenant_id, email),
    constraint hr_emails_shape check (email = lower(email) and position('@' in email) > 1)
);

alter table hr_emails enable row level security;
alter table hr_emails force row level security;

create policy tenant_isolation on hr_emails
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, delete on hr_emails to dlp_app, dlp_system;
