-- G-103: Persistent lockout + growing timeout
-- Tracks failed local-auth attempts per user and enforces progressive lockouts.
-- Timeout grows: 1min -> 5min -> 15min -> 1hr -> 4hr on repeated lockouts.

create table account_lockouts (
    tenant_id      uuid not null references tenants (id) on delete cascade,
    user_id        uuid not null,
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade,
    locked_until   timestamptz not null,
    failed_count   int not null default 1,
    last_failed_at timestamptz not null default now(),
    created_at     timestamptz not null default now(),

    primary key (tenant_id, user_id)
);

alter table account_lockouts enable row level security;
alter table account_lockouts force row level security;

create policy tenant_isolation on account_lockouts
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on account_lockouts to dlp_app;
