-- Service accounts: a first-class, scoped, rotatable identity for a script or
-- integration to authenticate as, distinct from a human's session cookie or
-- the development-only shared token in internal/server/auth/dev.go.
--
-- Before this, the only bearer credential a production deployment could issue
-- was none: buildVerifier in cmd/dssone-server/main.go returns auth.Disabled{}
-- unless -dev-principal is set, so every integration a bank wanted to build
-- against this console had nothing to authenticate with that was not also a
-- human's own session.
--
-- A service account is a row in `users` -- see internal/server/api/middleware.go's
-- own comment: "A bearer token, used by scripts and integrations" is already
-- a first-class credential type in the threat model this table catches up to.
-- Reusing `users` rather than a parallel identity table means every place
-- that already resolves "who did this" from a user id -- the audit log,
-- incident assignment, RLS -- keeps working for a service account with no
-- separate wiring, and its role is the same four-value vocabulary
-- (owner/admin/analyst/auditor) an operator already understands.
alter table users add column is_service_account boolean not null default false;

-- Compliance probes read ListUsers to bound the admin population and measure
-- evidence-access grants (internal/server/compliance/probes.go). Those are
-- questions about standing human access, and a service account minted with
-- a broad role would silently skew both -- so ListUsers filters this column
-- out and a separate ListServiceAccounts exists for the console page that
-- manages them.
create index users_service_account_idx on users (tenant_id) where is_service_account;

-- One service-account identity can hold more than one token -- rotation means
-- minting the replacement before revoking the one it replaces, the same
-- reason a bank does not delete an old key before confirming the new one
-- works. Each token is independently revocable and carries its own
-- last-used timestamp, so an operator can tell which integration is still
-- using a credential before turning it off.
create table service_account_tokens (
    id           uuid primary key,
    tenant_id    uuid not null references tenants (id) on delete cascade,
    user_id      uuid not null,

    -- Only the hash, same reasoning as sessions.token_hash: 256 bits from
    -- crypto/rand leaves nothing to guess, so a fast hash keeps lookup a
    -- single indexed query.
    token_hash   bytea not null unique,
    label        text  not null default '',

    -- Never null. A service-account token is exactly the "operator asked for
    -- 'never expires' and will ask again in a year when it leaks" case
    -- enrollment_tokens.expires_at was already written not to allow -- the API
    -- layer enforces a maximum lifetime the same way maxTokenLifetime does
    -- for enrollment tokens.
    expires_at   timestamptz not null,
    revoked_at   timestamptz,
    last_used_at timestamptz,

    created_by   uuid,
    created_at   timestamptz not null default now(),

    unique (tenant_id, id),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade
);
create index service_account_tokens_user_idx
    on service_account_tokens (tenant_id, user_id, created_at desc);
-- Every authenticated request through a service-account token is a lookup by
-- hash; this is what keeps it a single indexed query rather than a scan.
-- (token_hash is already unique above, which Postgres backs with an index,
-- but naming it here documents that the index is load-bearing, not incidental.)

alter table service_account_tokens enable row level security;
alter table service_account_tokens force row level security;

create policy tenant_isolation on service_account_tokens
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on service_account_tokens to dlp_app, dlp_system;
