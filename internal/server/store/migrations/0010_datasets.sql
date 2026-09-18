-- Exact-match datasets.
--
-- What this table holds is a Bloom filter and a count. What it deliberately does
-- not hold is the tenant's data: the uploaded CSV is tokenised in the request
-- goroutine, hashed into the filter, and discarded. There is no column it could
-- be written to and no code path that would.
--
-- The salt is sealed with the same KEK as the tenant's CA keys. It travels to
-- endpoints inside the signed bundle, so it is not a secret from the fleet --
-- but it is a secret from anyone who reaches this table without also reaching
-- the key management service, which is the boundary that matters for a database
-- backup or a stolen replica.

create table edm_datasets (
    id         uuid primary key,
    tenant_id  uuid not null references tenants (id) on delete cascade,
    name       text not null
        constraint edm_datasets_name_check check (name ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    -- Column names only. Carried so the console can say which columns are
    -- indexed; no values, ever.
    fields     jsonb not null,
    -- Row count, for the console and for sizing a rebuild.
    records    integer not null default 0,
    -- The filter itself.
    bits       bytea not null,
    hashes     smallint not null,
    -- Sealed per-tenant salt.
    salt_sealed bytea not null,

    created_at timestamptz not null default now(),
    created_by uuid,
    updated_at timestamptz not null default now(),

    unique (tenant_id, id),
    -- One index per name per tenant. Re-uploading replaces it, which is what a
    -- nightly CRM export does.
    unique (tenant_id, name),
    foreign key (tenant_id, created_by) references users (tenant_id, id) on delete set null
);

alter table edm_datasets enable row level security;
alter table edm_datasets force row level security;

create policy tenant_isolation on edm_datasets
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on edm_datasets to dlp_app, dlp_system;
