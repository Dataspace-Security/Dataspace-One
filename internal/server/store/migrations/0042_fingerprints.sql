-- Document fingerprints.
--
-- internal/fingerprint's own package comment has the full reasoning; in one
-- line: this is edm_datasets' own discipline applied to a whole document
-- instead of a customer record. A reference document handed to this feature
-- to detect its own leak is frequently as sensitive as the leak itself, so
-- what this table holds is a Bloom filter over the document's word-shingles
-- and a count, never the document's text. The upload is shingled in the
-- request goroutine, hashed into the filter, and discarded -- there is no
-- column here it could be written to.
--
-- The salt is sealed with the same KEK as the tenant's CA keys and
-- edm_datasets' own salt, for the same reason: it travels to endpoints
-- inside the signed bundle, so it is not a secret from the fleet, but it is
-- a secret from anyone who reaches this table without also reaching the key
-- management service.

create table fingerprints (
    id         uuid primary key,
    tenant_id  uuid not null references tenants (id) on delete cascade,
    name       text not null
        constraint fingerprints_name_check check (name ~ '^[a-z0-9][a-z0-9_-]{1,62}$'),
    -- Distinct shingles indexed -- the denominator a scan's containment
    -- fraction is measured against, and what the console shows in place of
    -- a document it will never hold.
    shingles   integer not null default 0,
    -- The filter itself.
    bits       bytea not null,
    hashes     smallint not null,
    -- Sealed per-tenant salt.
    salt_sealed bytea not null,

    created_at timestamptz not null default now(),
    created_by uuid,
    updated_at timestamptz not null default now(),

    unique (tenant_id, id),
    -- One fingerprint per name per tenant. Re-uploading replaces it.
    unique (tenant_id, name),
    -- `on delete set null` names the column, not the whole key -- otherwise
    -- deleting a user would try to null tenant_id too, which is `not null`
    -- and fails the delete. 0018_composite_set_null.sql's own header has
    -- the full defect; edm_datasets carries the identical fix.
    foreign key (tenant_id, created_by) references users (tenant_id, id)
        on delete set null (created_by)
);

alter table fingerprints enable row level security;
alter table fingerprints force row level security;

create policy tenant_isolation on fingerprints
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on fingerprints to dlp_app, dlp_system;

-- A fingerprint match raises a file's label the same unconditional way an
-- exact-data-match does (see internal/agent/decision/fingerprints.go), so
-- events need the same shape of evidence column 0014_risk_explainability.sql
-- gave `datasets`: counts an analyst can read, never the document.
alter table events add column fingerprints jsonb not null default '[]'::jsonb;
