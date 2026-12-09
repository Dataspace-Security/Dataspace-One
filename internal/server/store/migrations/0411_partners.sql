-- PRD 45: MSSP and MSP partner hierarchy.
--
-- platform -> partner -> customer organisation -> workspace.
--
-- A partner is a tenant marked as one (tenants.partner). Its staff are that
-- tenant's own users -- sign-in, MFA, SSO and sessions are the ones every
-- workspace has -- each with a partner role and either every customer or a
-- named list (partner_staff, partner_staff_customers).
--
-- A customer is linked to a partner (partner_customers) by the partner
-- provisioning it, or by the partner redeeming a one-time code the
-- customer's administrator issued (partner_link_codes). The link carries the
-- most the customer allows (max_role). The customer revokes it at will.
--
-- A partner staff member who enters a customer acts as a partner user of
-- that customer's tenant: users.partner_tenant_id and partner_staff_id set,
-- an address that cannot receive mail (so nobody can sign in to it with a
-- code), and the role min(staff role, link max_role). Everything they do is
-- in the customer's own audit trail under that user. store.LookupSession
-- re-checks the link and the staff scope on every request, so a revocation
-- on either side ends the session at once.

alter table tenants add column partner boolean not null default false;

create table partner_customers (
    partner_tenant_id uuid not null references tenants (id) on delete cascade,
    customer_tenant_id uuid not null references tenants (id) on delete cascade,
    max_role text not null default 'admin' check (max_role in ('admin', 'analyst', 'auditor')),
    linked_at timestamptz not null,
    linked_by text not null default '' check (char_length(linked_by) <= 320),
    how text not null check (how in ('provisioned', 'code')),
    revoked_at timestamptz,
    revoked_by text not null default '' check (char_length(revoked_by) <= 320),
    primary key (partner_tenant_id, customer_tenant_id),
    check (partner_tenant_id <> customer_tenant_id)
);
create index partner_customers_customer on partner_customers (customer_tenant_id) where revoked_at is null;

create table partner_staff (
    partner_tenant_id uuid not null references tenants (id) on delete cascade,
    user_id uuid not null,
    role text not null check (role in ('partner_admin', 'partner_analyst', 'partner_readonly')),
    all_customers boolean not null default false,
    updated_at timestamptz not null,
    primary key (partner_tenant_id, user_id),
    foreign key (partner_tenant_id, user_id) references users (tenant_id, id) on delete cascade
);

create table partner_staff_customers (
    partner_tenant_id uuid not null,
    user_id uuid not null,
    customer_tenant_id uuid not null references tenants (id) on delete cascade,
    primary key (partner_tenant_id, user_id, customer_tenant_id),
    foreign key (partner_tenant_id, user_id) references partner_staff (partner_tenant_id, user_id) on delete cascade
);

create table partner_link_codes (
    id uuid primary key,
    customer_tenant_id uuid not null references tenants (id) on delete cascade,
    code_hash bytea not null unique,
    max_role text not null check (max_role in ('admin', 'analyst', 'auditor')),
    created_by text not null check (char_length(created_by) <= 320),
    created_at timestamptz not null,
    expires_at timestamptz not null,
    used_at timestamptz,
    used_by_partner uuid references tenants (id) on delete set null,
    check (expires_at > created_at and expires_at <= created_at + interval '7 days')
);

-- The partner user a staff member acts as inside a customer tenant.
alter table users
    add column partner_tenant_id uuid references tenants (id) on delete cascade,
    add column partner_staff_id uuid;

-- Row security. The link is read from both sides: by the partner (its
-- customers) and by the customer (who manages it). Each sees the rows that
-- name it, and only the system role writes across tenants.
alter table partner_customers enable row level security;
alter table partner_customers force row level security;
create policy tenant_isolation on partner_customers
    using (partner_tenant_id = app_current_tenant() or customer_tenant_id = app_current_tenant())
    with check (partner_tenant_id = app_current_tenant() or customer_tenant_id = app_current_tenant());

alter table partner_staff enable row level security;
alter table partner_staff force row level security;
create policy tenant_isolation on partner_staff
    using (partner_tenant_id = app_current_tenant())
    with check (partner_tenant_id = app_current_tenant());

alter table partner_staff_customers enable row level security;
alter table partner_staff_customers force row level security;
create policy tenant_isolation on partner_staff_customers
    using (partner_tenant_id = app_current_tenant())
    with check (partner_tenant_id = app_current_tenant());

alter table partner_link_codes enable row level security;
alter table partner_link_codes force row level security;
create policy tenant_isolation on partner_link_codes
    using (customer_tenant_id = app_current_tenant())
    with check (customer_tenant_id = app_current_tenant());

grant select, insert, update, delete on partner_customers, partner_staff, partner_staff_customers,
    partner_link_codes to dlp_app, dlp_system;
