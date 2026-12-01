-- G-103: MFA-specific growing lockout, separate from the password counter.
-- The same steps as account_lockouts: 1m, 5m, 15m, 1h, then 4h.
-- A recovery code still opens the account; a bad authenticator code does not
-- share the password counter, and a bad password does not share this one.

create table mfa_lockouts (
    tenant_id      uuid not null references tenants (id) on delete cascade,
    user_id        uuid not null,
    foreign key (tenant_id, user_id) references users (tenant_id, id) on delete cascade,
    locked_until   timestamptz not null,
    failed_count   int not null default 1,
    last_failed_at timestamptz not null default now(),
    created_at     timestamptz not null default now(),

    primary key (tenant_id, user_id)
);

alter table mfa_lockouts enable row level security;
alter table mfa_lockouts force row level security;

create policy tenant_isolation on mfa_lockouts
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on mfa_lockouts to dlp_app;
