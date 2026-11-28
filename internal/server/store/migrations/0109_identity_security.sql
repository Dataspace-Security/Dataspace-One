-- Identity and console security: the lines on a bank's security
-- questionnaire that are about who reaches the console and how.
--
-- 1. tenant_identity_settings. One row per workspace: whether a second
--    factor is required (and for whom), whether an identity provider's own
--    MFA claim counts, the idle timeout, and the IP allow-list for the
--    console and API. Agents never read it: their listener is a different
--    server with its own mTLS identity.
--
-- 2. sessions gain how they were signed in (auth_method), when and how a
--    second factor was last proven on them (mfa_at, mfa_method) -- the
--    first is what "fresh within five minutes" for step-up is measured
--    against -- and active_at, the last request a person (not a poll) made,
--    which the idle timeout slides on.
--
-- 3. user_totp and user_passkeys: the second factors. The TOTP secret is
--    sealed with the key encryption key; a passkey row holds only a public
--    key. last_step makes each TOTP code work once.
--
-- 4. auth_ceremonies: a WebAuthn challenge or a SAML request id between its
--    two legs, consumed once and short-lived.
--
-- 5. tenant_saml and saml_assertions: SAML 2.0 beside OIDC, and the replay
--    record of every assertion accepted until it could no longer be.

create table tenant_identity_settings (
    tenant_id            uuid primary key references tenants (id) on delete cascade,
    mfa_required         text not null default 'off'
        constraint tenant_identity_settings_mfa_chk check (mfa_required in ('off', 'admins', 'all')),
    accept_idp_mfa       boolean not null default true,
    idle_timeout_minutes integer not null default 30
        constraint tenant_identity_settings_idle_chk check (idle_timeout_minutes between 5 and 720),
    ip_allowlist         text[] not null default '{}'
        constraint tenant_identity_settings_ip_len check (cardinality(ip_allowlist) <= 200),
    updated_by           uuid,
    updated_at           timestamptz not null default now()
);

alter table tenant_identity_settings enable row level security;
alter table tenant_identity_settings force row level security;

create policy tenant_isolation on tenant_identity_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on tenant_identity_settings to dlp_app, dlp_system;

alter table sessions
    add column auth_method text,
    add column mfa_method  text
        constraint sessions_mfa_method_chk check (mfa_method in ('totp', 'passkey', 'idp')),
    add column mfa_at      timestamptz,
    add column active_at   timestamptz not null default now();

create table user_totp (
    tenant_id    uuid not null references tenants (id) on delete cascade,
    user_id      uuid not null,
    secret       bytea not null,
    confirmed_at timestamptz,
    last_step    bigint not null default 0,
    created_at   timestamptz not null default now(),

    primary key (tenant_id, user_id),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade
);

alter table user_totp enable row level security;
alter table user_totp force row level security;

create policy tenant_isolation on user_totp
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on user_totp to dlp_app, dlp_system;

create table user_passkeys (
    id               uuid primary key,
    tenant_id        uuid not null references tenants (id) on delete cascade,
    user_id          uuid not null,
    credential_id    bytea not null,
    -- The whole go-webauthn Credential (public key, flags, sign count,
    -- attestation type, transports), as the library marshals it: the
    -- columns below are copies kept for listing and for the unique index.
    credential       jsonb not null,
    name             text not null default ''
        constraint user_passkeys_name_len check (length(name) <= 80),
    backed_up        boolean not null default false,
    created_at       timestamptz not null default now(),
    last_used_at     timestamptz,

    unique (tenant_id, credential_id),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade
);
create index user_passkeys_user_idx on user_passkeys (tenant_id, user_id);

alter table user_passkeys enable row level security;
alter table user_passkeys force row level security;

create policy tenant_isolation on user_passkeys
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on user_passkeys to dlp_app, dlp_system;

create table auth_ceremonies (
    tenant_id  uuid not null references tenants (id) on delete cascade,
    id         text not null,
    kind       text not null
        constraint auth_ceremonies_kind_chk
            check (kind in ('passkey_register', 'passkey_login', 'passkey_verify', 'saml_request')),
    user_id    uuid,
    session_id uuid,
    data       bytea not null default '',
    created_at timestamptz not null default now(),
    expires_at timestamptz not null,

    primary key (tenant_id, id)
);
create index auth_ceremonies_expiry_idx on auth_ceremonies (expires_at);

alter table auth_ceremonies enable row level security;
alter table auth_ceremonies force row level security;

create policy tenant_isolation on auth_ceremonies
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on auth_ceremonies to dlp_app, dlp_system;

create table tenant_saml (
    tenant_id        uuid primary key references tenants (id) on delete cascade,
    enabled          boolean not null default true,
    -- The IdP's metadata as received, and where it came from when it was
    -- fetched rather than pasted. Signing certificates are read from it on
    -- every sign-in, so replacing the metadata is how a rotated IdP
    -- certificate is taken up.
    idp_metadata     text not null,
    metadata_url     text not null default '',
    idp_entity_id    text not null,
    -- This workspace's own SP key pair, sealed with the key encryption key;
    -- it signs nothing the IdP must trust, and decrypts encrypted assertions.
    sp_key           bytea not null,
    sp_cert          bytea not null,
    email_attribute  text not null default '',
    groups_attribute text not null default '',
    group_roles      jsonb not null default '{}',
    allowed_domains  text[] not null default '{}',
    provision_users  boolean not null default false,
    default_role     text not null default 'analyst'
        constraint tenant_saml_default_role_check
            check (default_role in ('owner', 'admin', 'analyst', 'auditor')),
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now()
);

alter table tenant_saml enable row level security;
alter table tenant_saml force row level security;

create policy tenant_isolation on tenant_saml
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on tenant_saml to dlp_app, dlp_system;

create table saml_assertions (
    tenant_id    uuid not null references tenants (id) on delete cascade,
    assertion_id text not null,
    expires_at   timestamptz not null,

    primary key (tenant_id, assertion_id)
);
create index saml_assertions_expiry_idx on saml_assertions (expires_at);

alter table saml_assertions enable row level security;
alter table saml_assertions force row level security;

create policy tenant_isolation on saml_assertions
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on saml_assertions to dlp_app, dlp_system;
