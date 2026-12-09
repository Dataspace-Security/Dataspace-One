-- PRD 16: LDAP / Active Directory sign-in for console members, per
-- workspace. Until now LDAP was only a discovery and directory-sync source
-- (0410, 0417); this is the sign-in path.
--
-- The rules the schema holds:
--   * ldaps:// always, or ldap:// only with StartTLS (ldap_signin_transport):
--     the user's own password crosses the wire on the verifying bind, so a
--     clear-text connection is refused here as well as in Go;
--   * the service account's bind password is sealed under the deployment
--     key (pki.Sealer) and never readable back through the API;
--   * group_roles maps a directory group (its CN or full DN, compared
--     case-insensitively) to a built-in role; owner is never a mapping
--     target (only an owner makes an owner, on the Members page).
--
-- MFA is not configured here: an LDAP session is born without a second
-- factor, so the workspace's MFA rule applies on top exactly as for any
-- other password sign-in. Lockout counting reuses account_lockouts.

create table tenant_ldap_signin (
    tenant_id       uuid primary key references tenants (id) on delete cascade,
    enabled         boolean not null default false,
    url             text not null check (char_length(url) between 8 and 500),
    start_tls       boolean not null default false,
    ca_pem          text not null default '' check (char_length(ca_pem) <= 20000),
    bind_dn         text not null check (char_length(bind_dn) between 1 and 500),
    bind_password_sealed bytea not null,
    base_dn         text not null check (char_length(base_dn) between 1 and 500),
    -- Which attributes a typed username is matched against: any of upn,
    -- sam, mail. Default: all three, the way people type their AD login.
    login_attributes text[] not null default '{upn,sam,mail}'
        check (login_attributes <@ array['upn', 'sam', 'mail']::text[] and cardinality(login_attributes) >= 1),
    group_roles     jsonb not null default '{}'::jsonb
        check (jsonb_typeof(group_roles) = 'object' and octet_length(group_roles::text) <= 32768),
    default_role    text not null default 'analyst'
        check (default_role in ('admin', 'analyst', 'auditor')),
    -- Create a console account at first sign-in. Off: only people already
    -- on the Members page may sign in with their directory password.
    provision_users boolean not null default false,
    -- The directory attribute naming a person's department (AD: department);
    -- fills the tenant structure (0533) where present.
    department_attribute text not null default 'department' check (char_length(department_attribute) <= 64),
    last_ok_at      timestamptz,
    last_error      text not null default '' check (char_length(last_error) <= 500),
    last_error_at   timestamptz,
    updated_by      uuid,
    updated_at      timestamptz not null default now(),
    constraint ldap_signin_transport check (
        url ~* '^ldaps://' or (url ~* '^ldap://' and start_tls)
    )
);

alter table tenant_ldap_signin enable row level security;
alter table tenant_ldap_signin force row level security;
create policy tenant_isolation on tenant_ldap_signin
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on tenant_ldap_signin to dlp_app, dlp_system;
