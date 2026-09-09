-- Agent enrollment: issuing CAs, enrollment tokens, device certificates.
-- See docs/AGENT_PROTOCOL.md §1 and docs/adr/0006-per-tenant-issuing-ca.md.

-- One issuing CA per tenant. The tenant a device belongs to is decided by which
-- CA signed its chain, so this table is the trust root of agent authentication.
create table tenant_cas (
    id          uuid primary key,
    tenant_id   uuid        not null references tenants (id) on delete cascade,
    common_name text        not null,
    certificate bytea       not null,
    -- Sealed with AES-256-GCM under the key encryption key. A database dump
    -- without the KEK yields no usable signing key.
    private_key bytea       not null,
    -- SHA-256 of the certificate DER. Globally unique, and the lookup key that
    -- maps a verified chain back to a tenant.
    fingerprint bytea       not null unique,
    not_before  timestamptz not null,
    not_after   timestamptz not null,
    created_at  timestamptz not null default now(),
    -- A retired CA stays in the trust pool until its last device certificate
    -- expires; removing it immediately would lock out the whole fleet.
    retired_at  timestamptz,

    unique (tenant_id, id)
);
create index tenant_cas_tenant_idx on tenant_cas (tenant_id);
-- At most one active CA per tenant.
create unique index tenant_cas_one_active_idx on tenant_cas (tenant_id) where retired_at is null;

-- Enrollment tokens are the credential an installer carries. They are shared
-- secrets that travel through imaging scripts, MDM payloads, and chat messages,
-- so they are short-lived, countable, and revocable -- and never stored.
create table enrollment_tokens (
    id              uuid primary key,
    tenant_id       uuid  not null references tenants (id) on delete cascade,
    device_group_id uuid,
    -- SHA-256 of the token. The plaintext is returned once, at creation.
    token_hash      bytea not null unique,
    label           text  not null default '',
    -- 0 means unlimited, for the golden-image case. Prefer a finite cap.
    max_uses        integer     not null default 0,
    uses            integer     not null default 0,
    expires_at      timestamptz not null,
    revoked_at      timestamptz,
    created_by      uuid,
    created_at      timestamptz not null default now(),

    unique (tenant_id, id),
    foreign key (tenant_id, device_group_id)
        references device_groups (tenant_id, id) on delete set null,
    constraint enrollment_tokens_uses_check
        check (uses >= 0 and (max_uses = 0 or uses <= max_uses)),
    constraint enrollment_tokens_max_uses_check check (max_uses >= 0)
);
create index enrollment_tokens_tenant_idx on enrollment_tokens (tenant_id);

-- Every certificate ever issued to a device, including superseded ones. An
-- agent presenting a certificate is only trusted if the certificate is recorded
-- here and not revoked, so this table is also the revocation list.
create table device_certificates (
    id                uuid primary key,
    tenant_id         uuid  not null references tenants (id) on delete cascade,
    device_id         uuid  not null,
    ca_id             uuid  not null,
    serial_number     text  not null,
    fingerprint       bytea not null unique,
    not_before        timestamptz not null,
    not_after         timestamptz not null,
    issued_at         timestamptz not null default now(),
    revoked_at        timestamptz,
    revocation_reason text,

    unique (tenant_id, id),
    unique (tenant_id, serial_number),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete cascade,
    foreign key (tenant_id, ca_id) references tenant_cas (tenant_id, id) on delete restrict
);
create index device_certificates_device_idx on device_certificates (tenant_id, device_id, not_after desc);

-- A device that cannot renew for 60 days is quarantined in the console rather
-- than silently dropped: a fleet going quiet is a signal, not a cleanup task.
alter table devices add column quarantined_at timestamptz;
alter table devices add column quarantine_reason text;

-- RLS for the new tables. Same shape as 0002_rls.sql; the meta-test in
-- isolation_test.go fails the build if a tenant-scoped table is missed here.
do $$
declare
    t text;
begin
    foreach t in array array['tenant_cas', 'enrollment_tokens', 'device_certificates']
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

-- Certificate issuance is history. Revocation is an update to revoked_at, which
-- the application does through dlp_system.
revoke update, delete on device_certificates from dlp_app;
-- A tenant's own CA private key is never read on the request path; issuance
-- runs through the system role.
revoke select, update, delete on tenant_cas from dlp_app;
