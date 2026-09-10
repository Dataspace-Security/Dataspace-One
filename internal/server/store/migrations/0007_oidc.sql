-- Per-tenant OpenID Connect configuration.
--
-- One IdP per tenant, and the tenant is decided by which configuration the flow
-- was started against -- never by a claim inside the token the IdP returns.
-- Same reasoning as per-tenant issuing CAs (ADR-0006): a claim is data the
-- application has to parse and check correctly on every sign-in, and a mistake
-- there is a cross-tenant authentication bypass. Which config ran is structural.

create table tenant_oidc (
    tenant_id     uuid primary key references tenants (id) on delete cascade,
    issuer        text  not null,
    client_id     text  not null,
    -- Sealed with the same key encryption key as the CA and signing keys. A
    -- database dump without the KEK yields no usable IdP credential.
    client_secret bytea not null,

    -- Empty means any address the IdP authenticates. Populated, it restricts
    -- sign-in to these email domains -- which matters when a tenant's IdP is a
    -- shared directory that also holds contractors and partners.
    allowed_domains text[] not null default '{}',

    -- Whether a user unknown to us is created on first successful sign-in.
    -- Off by default: an IdP that authenticates a wider population than the
    -- customer intends would otherwise silently grant console access.
    provision_users boolean not null default false,
    default_role    text    not null default 'analyst'
        constraint tenant_oidc_default_role_check
            check (default_role in ('owner', 'admin', 'analyst', 'auditor')),

    created_at timestamptz not null default now(),
    updated_at timestamptz not null default now()
);

alter table tenant_oidc enable row level security;
alter table tenant_oidc force row level security;
create policy tenant_isolation on tenant_oidc
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on tenant_oidc to dlp_app, dlp_system;

-- The client secret is never needed on the request path; the sign-in flow runs
-- through the system role, which is also the only path that knows a tenant
-- before one is established.
revoke select, update, delete on tenant_oidc from dlp_app;
