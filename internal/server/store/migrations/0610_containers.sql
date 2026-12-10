-- PRD 7.17 / 14 containers: registry connections, the image inventory with
-- the packages, findings and signature state of each digest, the promotion
-- policy (answered to clusters as an admission webhook) and remediation
-- tracking. Images are never run: the packages come from reading the
-- layers' package databases, or from an uploaded SBOM.

create table container_registries (
    tenant_id     uuid not null references tenants (id) on delete cascade,
    id            uuid not null,
    name          text not null check (char_length(btrim(name)) between 1 and 100),
    provider      text not null check (provider in ('generic', 'ghcr', 'ecr', 'acr', 'harbor')),
    base_url      text not null check (base_url ~ '^https://[^/?#@ ]+$'),
    username      text not null default '' check (char_length(username) <= 200),
    -- The pull secret (password, token, or for ECR the AWS secret key),
    -- sealed under the KEK; never served back.
    secret_sealed bytea,
    -- Repositories to scan; empty reads the registry's catalogue.
    repositories  text[] not null default '{}' check (cardinality(repositories) <= 200),
    created_by    uuid,
    created_at    timestamptz not null default now(),
    last_read_at  timestamptz,
    last_error    text not null default '' check (char_length(last_error) <= 500),
    primary key (tenant_id, id),
    unique (tenant_id, name)
);

alter table container_registries enable row level security;
alter table container_registries force row level security;
create policy tenant_isolation on container_registries
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on container_registries to dlp_app, dlp_system;

-- One row per image digest the workspace knows: from a registry scan or an
-- uploaded SBOM. ref is the normalised registry host and repository.
create table container_images (
    tenant_id        uuid not null references tenants (id) on delete cascade,
    ref              text not null check (char_length(ref) between 3 and 400),
    digest           text not null check (digest ~ '^sha256:[a-f0-9]{64}$'),
    registry_id      uuid,
    source           text not null check (source in ('registry', 'sbom')),
    sbom_format      text not null default '' check (sbom_format in ('', 'cyclonedx', 'spdx')),
    tags             text[] not null default '{}',
    platform         text not null default '',
    created          timestamptz,
    base_name        text not null default '' check (char_length(base_name) <= 400),
    os_id            text not null default '',
    os_version       text not null default '',
    packages         jsonb not null default '[]',
    notes            jsonb not null default '[]',
    findings         jsonb not null default '[]',
    summary          jsonb not null default '{}',
    signature        text not null default '' check (signature in ('', 'unsigned', 'verified', 'invalid', 'keyless', 'unknown')),
    signature_detail text not null default '' check (char_length(signature_detail) <= 500),
    scanned_at       timestamptz,
    scan_error       text not null default '' check (char_length(scan_error) <= 500),
    primary key (tenant_id, ref, digest)
);
create index container_images_ref_idx on container_images (tenant_id, ref);

alter table container_images enable row level security;
alter table container_images force row level security;
create policy tenant_isolation on container_images
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on container_images to dlp_app, dlp_system;

-- The promotion policy. webhook_token_hash is the SHA-256 of the secret in
-- the admission webhook's URL; the endpoint finds the workspace by it
-- through the system pool, since a cluster calling in has no session.
create table container_policy (
    tenant_id          uuid primary key references tenants (id) on delete cascade,
    policy             jsonb not null,
    public_keys        text[] not null default '{}' check (cardinality(public_keys) <= 20),
    webhook_token_hash bytea unique,
    updated_by         uuid,
    updated_at         timestamptz not null default now()
);

alter table container_policy enable row level security;
alter table container_policy force row level security;
create policy tenant_isolation on container_policy
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on container_policy to dlp_app, dlp_system;

-- "Rebuild needed" for one CVE in one image repository, opened when a
-- running digest has the finding and resolved only when a new digest
-- without it is seen running. A running container is never patched.
create table container_remediations (
    tenant_id       uuid not null references tenants (id) on delete cascade,
    id              uuid not null,
    ref             text not null,
    cve             text not null check (cve ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    status          text not null check (status in ('rebuild_needed', 'resolved')),
    opened_digest   text not null,
    opened_at       timestamptz not null,
    resolved_digest text not null default '',
    resolved_at     timestamptz,
    primary key (tenant_id, id)
);
create unique index container_remediations_open_idx
    on container_remediations (tenant_id, ref, cve) where status = 'rebuild_needed';

alter table container_remediations enable row level security;
alter table container_remediations force row level security;
create policy tenant_isolation on container_remediations
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());
grant select, insert, update, delete on container_remediations to dlp_app, dlp_system;
