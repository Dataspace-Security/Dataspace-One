-- 0313: patch_exceptions lets an operator waive a specific package for a
-- specific endpoint or group. Exceptions never count as compliant, have a
-- mandatory owner, reason, expiry at most one year from creation and a
-- reinstall_on_expiry flag.

create table patch_exceptions (
    id               uuid primary key default gen_random_uuid(),
    tenant_id        uuid not null references tenants (id) on delete cascade,
    scope            text not null check (scope in ('endpoint','group')),
    endpoint_id      text,
    group_id         uuid,
    package_id       text not null,
    owner            text not null,
    reason           text not null,
    expires_at       timestamptz not null,
    reinstall_on_expiry boolean not null default true,
    alerted_at       timestamptz,
    created_by       text,
    created_at       timestamptz not null default now(),

    constraint exceptions_endpoint_or_group
        check ((scope = 'endpoint' and endpoint_id is not null and group_id is null)
            or (scope = 'group' and group_id is not null and endpoint_id is null)),
    constraint exceptions_expiry_ok
        check (expires_at > now() and expires_at <= now() + interval '1 year')
);

create index patch_exceptions_tenant_idx on patch_exceptions (tenant_id);
create index patch_exceptions_package_idx on patch_exceptions (tenant_id, package_id);
create index patch_exceptions_endpoint_idx on patch_exceptions (tenant_id, endpoint_id) where endpoint_id is not null;
create index patch_exceptions_group_idx on patch_exceptions (tenant_id, group_id) where group_id is not null;
create index patch_exceptions_expires_idx on patch_exceptions (expires_at) where alerted_at is null;

alter table patch_exceptions enable row level security;
alter table patch_exceptions force row level security;

create policy tenant_isolation on patch_exceptions
    for all
    using (tenant_id = current_setting('app.tenant_id')::uuid)
    with check (tenant_id = current_setting('app.tenant_id')::uuid);

grant select, insert, update, delete on patch_exceptions to dlp_app, dlp_system;
