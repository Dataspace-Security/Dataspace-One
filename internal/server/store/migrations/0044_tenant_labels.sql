-- Tenant-defined label hierarchy.
--
-- detection.Label's own doc comment has always said tenants can define
-- their own hierarchy without code changes -- only Rank is meaningful to
-- the policy evaluator. Until now nothing let a tenant actually do that:
-- internal/detection shipped exactly four hardcoded labels, and
-- ParseLabelName recognised nothing else, so the promise that comment made
-- was never kept. This table is the write side; detection.ParseLabelNameIn
-- and detection.LabelFloorIn (the agent-side read path) are what checks it
-- alongside the four built-ins.
--
-- Scope, stated the same way the rest of this feature's docs are: this
-- reaches the operator-applied label floor only (dsctl label set/clear, the
-- remote label-floor command) -- not automatic content-based
-- classification, which still only ever produces one of the four built-ins.
-- See docs/features/01-detection-classification.md.

create table tenant_labels (
    id         uuid primary key,
    tenant_id  uuid not null references tenants (id) on delete cascade,
    -- A display name, not a machine identifier -- the same thing a
    -- .dlplabel sidecar or a policy condition's Label field would carry.
    name       text not null
        constraint tenant_labels_name_check check (name ~ '^[A-Za-z][A-Za-z0-9 _-]{1,62}$'),
    rank       integer not null,

    created_at timestamptz not null default now(),
    created_by uuid,

    unique (tenant_id, name),
    -- `on delete set null` names the column, not the whole key -- otherwise
    -- deleting a user would try to null tenant_id too, which is `not null`
    -- and fails the delete. 0018_composite_set_null.sql's own header has
    -- the full defect; fingerprints and edm_datasets carry the same fix.
    foreign key (tenant_id, created_by) references users (tenant_id, id)
        on delete set null (created_by)
);

alter table tenant_labels enable row level security;
alter table tenant_labels force row level security;

create policy tenant_isolation on tenant_labels
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on tenant_labels to dlp_app, dlp_system;
