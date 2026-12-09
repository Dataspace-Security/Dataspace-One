-- PRD 20: OAuth 2.0 client credentials for API clients, alongside API keys.
--
-- A client is a client_id and a secret (stored as a SHA-256 hash, never
-- readable back) bound to a service account and a set of the API-key scopes.
-- POST /api/v1/oauth/token exchanges them for an access token that lives
-- minutes, not months: it is minted as an ordinary service_account_tokens
-- row tagged with its client, so the bearer path, the scope check, the
-- usage count and revocation are the ones API keys already have.
--
-- Rotation keeps the previous secret valid until previous_valid_until (at
-- most 24 hours, set by Go) so a fleet of callers can be moved over without
-- an outage; revoking the client ends every live access token it minted.
create table oauth_clients (
    tenant_id           uuid not null references tenants (id) on delete cascade,
    id                  uuid not null,
    client_id           text not null unique check (client_id ~ '^dsoc_[a-z0-9]{24}$'),
    name                text not null check (char_length(btrim(name)) between 1 and 80),
    service_account_id  uuid not null,
    scopes              text[] not null check (cardinality(scopes) between 1 and 16),
    secret_hash         bytea not null,
    previous_secret_hash bytea,
    previous_valid_until timestamptz,
    token_ttl_seconds   integer not null default 900 check (token_ttl_seconds between 60 and 3600),
    created_by          uuid,
    created_at          timestamptz not null default now(),
    rotated_at          timestamptz,
    revoked_at          timestamptz,
    last_token_at       timestamptz,
    primary key (tenant_id, id),
    foreign key (tenant_id, service_account_id) references users (tenant_id, id) on delete cascade
);

alter table oauth_clients enable row level security;
alter table oauth_clients force row level security;
create policy tenant_isolation on oauth_clients
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update on oauth_clients to dlp_app, dlp_system;

alter table service_account_tokens add column oauth_client_id uuid;
create index service_account_tokens_oauth_idx on service_account_tokens (tenant_id, oauth_client_id)
    where oauth_client_id is not null;
