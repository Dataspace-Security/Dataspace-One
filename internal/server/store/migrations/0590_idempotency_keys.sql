-- Idempotency-Key support for state-changing API requests (PRD 23).
--
-- A client that retries a POST after a timeout cannot tell whether the first
-- attempt happened. With an Idempotency-Key header the server can: the first
-- request with a key claims a row here, runs, and stores its response; a retry
-- with the same key and the same request gets that stored response back
-- instead of doing the work twice. Keys are kept for 24 hours.
--
-- Keyed by tenant, by who sent it (a user or an API token) and by the key, so
-- two callers choosing the same key never see each other's responses.
create table idempotency_keys (
    tenant_id      uuid        not null references tenants (id) on delete cascade,
    -- 'user:<uuid>' or 'token:<uuid>': whose key this is.
    principal      text        not null check (length(principal) between 1 and 80),
    key            text        not null check (length(key) between 1 and 255),
    -- SHA-256 of method, path, query and body: a reused key with a different
    -- request is refused rather than answered with the wrong response.
    request_hash   bytea       not null,
    method         text        not null,
    path           text        not null,
    state          text        not null default 'in_progress'
        check (state in ('in_progress', 'completed')),
    status_code    integer,
    content_type   text        not null default '',
    location       text        not null default '',
    -- The response body, capped at 1 MiB by the server; larger responses are
    -- recorded with body_omitted and replayed as their status alone.
    body           bytea,
    body_omitted   boolean     not null default false,
    created_at     timestamptz not null default now(),
    completed_at   timestamptz,
    expires_at     timestamptz not null,

    primary key (tenant_id, principal, key)
);
create index idempotency_keys_expiry on idempotency_keys (expires_at);

alter table idempotency_keys enable row level security;
alter table idempotency_keys force row level security;
create policy tenant_isolation on idempotency_keys
    using (tenant_id = app_current_tenant()) with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on idempotency_keys to dlp_app, dlp_system;
