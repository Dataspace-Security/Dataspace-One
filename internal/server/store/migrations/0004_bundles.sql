-- Policy bundle compilation and distribution. See docs/POLICY_MODEL.md §5.

-- Ed25519 signing keys, one active per tenant. Deliberately NOT the tenant's
-- issuing CA key: a key used for two protocols means a weakness in one can forge
-- for the other, and these have very different lifetimes and blast radii. The
-- agent pins the public key at enrollment.
create table tenant_signing_keys (
    id          uuid primary key,
    tenant_id   uuid        not null references tenants (id) on delete cascade,
    public_key  bytea       not null,
    private_key bytea       not null, -- sealed under the same KEK as the CA keys
    created_at  timestamptz not null default now(),
    retired_at  timestamptz,

    unique (tenant_id, id)
);
create index tenant_signing_keys_tenant_idx on tenant_signing_keys (tenant_id);
create unique index tenant_signing_keys_one_active_idx
    on tenant_signing_keys (tenant_id) where retired_at is null;

create table policy_bundles (
    id              uuid primary key,
    tenant_id       uuid   not null references tenants (id) on delete cascade,
    -- Null means the tenant-wide default bundle, for devices in no group.
    device_group_id uuid,
    -- Monotonic per TENANT, not per device group.
    --
    -- Agents reject any bundle older than the one they hold, to stop a stale
    -- bundle being replayed at them to disable protection. If versions counted
    -- per group, moving a device from a busy group to a quiet one would hand it
    -- a lower number than it already had, and its own anti-rollback check would
    -- refuse every subsequent bundle. Counting per tenant makes the sequence
    -- meaningful wherever the device is.
    version         bigint not null,
    -- The exact bytes that were signed. Not a re-serialisation: verification
    -- must not depend on reproducing a marshalling byte for byte, for the same
    -- reason audit_log.detail is text rather than jsonb.
    payload         bytea  not null,
    signature       bytea  not null,
    signing_key_id  uuid   not null,
    policy_count    integer     not null default 0,
    compiled_at     timestamptz not null default now(),
    compiled_by     uuid,

    unique (tenant_id, id),
    unique (tenant_id, version),
    foreign key (tenant_id, device_group_id)
        references device_groups (tenant_id, id) on delete cascade,
    foreign key (tenant_id, signing_key_id)
        references tenant_signing_keys (tenant_id, id) on delete restrict
);
-- Newest bundle per group, which is the only query the distribution path makes.
create index policy_bundles_group_idx
    on policy_bundles (tenant_id, device_group_id, version desc);

alter table policy_bundles enable row level security;
alter table policy_bundles force row level security;
create policy tenant_isolation on policy_bundles
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

alter table tenant_signing_keys enable row level security;
alter table tenant_signing_keys force row level security;
create policy tenant_isolation on tenant_signing_keys
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on policy_bundles to dlp_app, dlp_system;
grant select, insert, update, delete on tenant_signing_keys to dlp_app, dlp_system;

-- A published bundle is what a device was told to enforce at a point in time.
-- Incidents cite it, so it is history.
revoke update, delete on policy_bundles from dlp_app;

-- As with the CA keys: the request path never needs the private half.
revoke select, update, delete on tenant_signing_keys from dlp_app;
