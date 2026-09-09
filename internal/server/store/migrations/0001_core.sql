-- Core entities. See docs/DATA_MODEL.md.
--
-- Two conventions run through this file and both are load-bearing:
--
--   1. Every tenant-scoped table carries tenant_id, indexed as the leading
--      column, and a UNIQUE (tenant_id, id) so that child tables can point at
--      it with a composite foreign key.
--
--   2. Foreign keys between tenant-scoped tables are composite and include
--      tenant_id. Referential integrity checks run with RLS bypassed, so a
--      plain FK would happily let a row in tenant A reference a row in tenant B.
--      Carrying tenant_id through the key makes that impossible at the schema
--      level rather than relying on the application to be careful.

create table tenants (
    id         uuid primary key,
    slug       text        not null unique,
    name       text        not null,
    edition    text        not null default 'saas'
        constraint tenants_edition_check check (edition in ('saas', 'private')),
    created_at timestamptz not null default now(),
    deleted_at timestamptz
);

create table users (
    id           uuid primary key,
    tenant_id    uuid        not null references tenants (id) on delete cascade,
    email        text        not null,
    display_name text,
    role         text        not null default 'analyst'
        constraint users_role_check check (role in ('owner', 'admin', 'analyst', 'auditor')),
    -- Viewing redacted match evidence is a separate grant from triaging an
    -- incident: plenty of analysts should see that Aadhaar data moved without
    -- being able to see any of it.
    may_view_evidence boolean     not null default false,
    disabled          boolean     not null default false,
    created_at        timestamptz not null default now(),

    unique (tenant_id, id),
    -- Email is unique per tenant, not globally. The same person can hold an
    -- account in two tenants and they are unrelated principals.
    unique (tenant_id, email)
);
create index users_tenant_idx on users (tenant_id);

create table device_groups (
    id         uuid primary key,
    tenant_id  uuid        not null references tenants (id) on delete cascade,
    name       text        not null,
    created_at timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, name)
);
create index device_groups_tenant_idx on device_groups (tenant_id);

create table devices (
    id              uuid primary key,
    tenant_id       uuid not null references tenants (id) on delete cascade,
    device_group_id uuid,
    -- Stable and hardware-derived, so a reinstall re-binds to this row instead
    -- of creating a second device and a second licence seat.
    machine_id      text        not null,
    hostname        text        not null,
    os              text        not null,
    os_version      text,
    agent_version   text,
    mode            text        not null default 'monitor'
        constraint devices_mode_check check (mode in ('monitor', 'enforce')),
    bundle_version  bigint      not null default 0,
    enrolled_at     timestamptz not null default now(),
    last_seen_at    timestamptz,

    unique (tenant_id, id),
    unique (tenant_id, machine_id),
    foreign key (tenant_id, device_group_id)
        references device_groups (tenant_id, id) on delete set null
);
create index devices_tenant_idx on devices (tenant_id);
create index devices_last_seen_idx on devices (tenant_id, last_seen_at desc);

create table policies (
    id              uuid primary key,
    tenant_id       uuid        not null references tenants (id) on delete cascade,
    name            text        not null,
    enabled         boolean     not null default false,
    severity        text        not null default 'medium',
    eval_order      integer     not null default 100,
    current_version integer     not null default 0,
    created_at      timestamptz not null default now(),
    updated_at      timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, name)
);
create index policies_tenant_idx on policies (tenant_id);

-- Immutable. Editing a policy writes a new version; incidents reference the
-- exact version that produced them, forever, so that "what rule was in force on
-- 12 March" has a real answer. UPDATE and DELETE are revoked from dlp_app in
-- 0002_rls.sql rather than merely discouraged in review.
create table policy_versions (
    tenant_id  uuid        not null,
    policy_id  uuid        not null,
    version    integer     not null,
    document   jsonb       not null,
    created_by uuid,
    created_at timestamptz not null default now(),

    primary key (policy_id, version),
    foreign key (tenant_id, policy_id) references policies (tenant_id, id) on delete cascade
);
create index policy_versions_tenant_idx on policy_versions (tenant_id);

create table incidents (
    id             uuid primary key,
    tenant_id      uuid not null references tenants (id) on delete cascade,
    -- One user copying 400 files is one incident, not 400. Getting this wrong
    -- makes the console unusable on day one of a real deployment.
    dedupe_key     text not null,
    status         text not null default 'new'
        constraint incidents_status_check check (status in ('new', 'investigating', 'resolved')),
    resolution     text
        constraint incidents_resolution_check
            check (resolution is null or resolution in ('false_positive', 'true_positive', 'accepted_risk')),
    severity       text    not null default 'medium',
    risk_score     integer not null default 0,
    channel        text,
    device_id      uuid,
    user_ref       text,
    policy_id      uuid,
    policy_version integer,
    assigned_to    uuid,
    first_seen     timestamptz not null,
    last_seen      timestamptz not null,
    event_count    integer     not null default 1,
    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now(),

    unique (tenant_id, id),
    unique (tenant_id, dedupe_key),
    foreign key (tenant_id, device_id) references devices (tenant_id, id) on delete set null,
    foreign key (tenant_id, policy_id) references policies (tenant_id, id) on delete set null,
    foreign key (tenant_id, assigned_to) references users (tenant_id, id) on delete set null
);
create index incidents_tenant_status_idx on incidents (tenant_id, status, last_seen desc);

-- Append-only, hash-chained. Cheap now; retrofitting it later would leave every
-- record written before the retrofit worthless as evidence.
create table audit_log (
    id          uuid primary key,
    tenant_id   uuid        not null references tenants (id) on delete cascade,
    seq         bigint      not null,
    occurred_at timestamptz not null default now(),
    actor_id    uuid,
    actor_email text,
    action      text        not null,
    target_type text,
    target_id   text,
    -- text, not jsonb, and deliberately so: this column is covered by the hash
    -- chain, and jsonb normalises what it stores (key order, number formats,
    -- whitespace). Hashing one representation and storing another means no row
    -- ever verifies. Storing the exact canonical bytes that were hashed lets an
    -- auditor re-derive row_hash with nothing but a SHA-256 implementation --
    -- no knowledge of PostgreSQL's jsonb semantics required. Cast to jsonb at
    -- query time on the rare occasions the console needs to look inside.
    detail      text        not null default '{}'
        constraint audit_log_detail_is_json check (detail::jsonb is not null),
    prev_hash   bytea       not null,
    row_hash    bytea       not null,

    unique (tenant_id, seq)
);
create index audit_log_tenant_time_idx on audit_log (tenant_id, occurred_at desc);
