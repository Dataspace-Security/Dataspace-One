-- G-105: OIDC group -> role mapping + strict IdP MFA enforcement
-- Adds columns to tenant_oidc for group-to-role mapping JSON and IdP MFA enforcement.

alter table tenant_oidc
    add column if not exists group_role_map jsonb not null default '{}'::jsonb,
    add column if not exists enforce_idp_mfa boolean not null default false;

comment on column tenant_oidc.group_role_map is
    'JSON map of IdP group claims to DSS ONE roles, e.g. {"Engineering": "admin"}';
comment on column tenant_oidc.enforce_idp_mfa is
    'When true, the IdP must attest MFA completion (acr/amr claims) for sign-in to succeed.';

grant select, update (group_role_map, enforce_idp_mfa) on tenant_oidc to dlp_app;
