-- G-102: Recovery codes per user (10 per user)
-- Stores SHA-256 hashes of one-time recovery codes.
-- A user may have multiple outstanding codes (up to 10), any one of which
-- can redeem the account when MFA is unavailable.

create table user_recovery_codes (
    id          uuid not null default gen_random_uuid() primary key,
    tenant_id   uuid not null references tenants (id) on delete cascade,
    user_id     uuid not null,
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade,
    code_hash   bytea not null,
    used_at     timestamptz,
    created_at  timestamptz not null default now(),

    -- One user may have up to 10 outstanding codes.
    unique (tenant_id, user_id, id)
);

alter table user_recovery_codes enable row level security;
alter table user_recovery_codes force row level security;

create policy tenant_isolation on user_recovery_codes
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on user_recovery_codes to dlp_app;

-- Index for finding unspent codes for a user.
create index if not exists user_recovery_codes_user_unused
    on user_recovery_codes (tenant_id, user_id)
    where used_at is null;
