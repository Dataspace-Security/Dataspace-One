-- Console sessions.
--
-- The console authenticates with an httpOnly cookie rather than holding a
-- bearer token in JavaScript. A token in localStorage is readable by any script
-- that gets injected into the page, and this console displays incident data
-- from files whose names an attacker may control.

create table sessions (
    id           uuid primary key,
    tenant_id    uuid  not null references tenants (id) on delete cascade,
    user_id      uuid  not null,
    -- Only the hash. The cookie value is 256 bits from crypto/rand, so there is
    -- nothing to guess and a fast hash is what keeps lookup a single indexed
    -- query -- same reasoning as enrollment tokens.
    token_hash   bytea not null unique,
    created_at   timestamptz not null default now(),
    expires_at   timestamptz not null,
    last_seen_at timestamptz not null default now(),
    revoked_at   timestamptz,
    user_agent   text,
    ip           text,

    unique (tenant_id, id),
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade
);
create index sessions_user_idx on sessions (tenant_id, user_id, created_at desc);
-- The retention sweep deletes expired rows; this makes finding them cheap.
create index sessions_expiry_idx on sessions (expires_at);

alter table sessions enable row level security;
alter table sessions force row level security;
create policy tenant_isolation on sessions
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on sessions to dlp_app, dlp_system;
