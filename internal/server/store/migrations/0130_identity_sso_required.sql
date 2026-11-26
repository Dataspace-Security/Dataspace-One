-- SSO required: when a workspace turns this on, signing in with an emailed
-- one-time code is refused for its members -- the identity provider (OIDC or
-- SAML) is the only regular way in. The email code stays the way the owner
-- gets back in through the recovery code and the break-glass fallback
-- window, because those are the ways out when SSO itself stops working.
--
-- Off by default: existing tenants sign in exactly as they do today, and an
-- upgrade never closes a sign-in path on them. Only an owner deliberately
-- turning the setting on refuses the code.

alter table tenant_identity_settings
    add column if not exists sso_required boolean not null default false;
