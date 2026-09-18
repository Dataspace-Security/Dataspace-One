-- Per-tenant, per-class retention. See docs/DATA_MODEL.md §5.
--
-- Until now this table's absence was the whole feature's absence: the retention
-- ceiling existed in a documentation table and in one compliance probe that
-- measured how far past it we were, and nothing deleted anything. A DLP product
-- that hoards event metadata about its customers' most sensitive files forever
-- is the breach it was bought to prevent, and DPDP's storage limitation applies
-- to us exactly as it applies to them.
--
-- # Where the numbers live
--
-- Floors and ceilings are here, as check constraints. Defaults are in Go, in
-- internal/server/retention. That split is deliberate and not a style choice: a
-- default is a product decision the console shows and the docs state, and it
-- changes when the product changes its mind. A floor is a safety property that
-- has to hold even when the application is wrong -- a bug, a bad migration, or
-- an operator with psql should not be able to set event retention to one day and
-- destroy an investigation. Putting a default here as well would give us two
-- places to change one number, which is how the two stop agreeing.
create table retention_settings (
    tenant_id uuid primary key references tenants (id) on delete cascade,

    -- Raw events. The floor is thirty days because an incident found on a Friday
    -- is investigated the following week, and because the accuracy corpus and
    -- the risk model both reason over a month of history.
    event_days integer not null
        constraint retention_event_days_range check (event_days between 30 and 3650),

    -- Redacted match evidence: the encrypted bytes on events.evidence. Shorter
    -- than the event by default and never longer, because it is the most
    -- sensitive thing this product stores. Expiring it is an update to null, not
    -- a row delete -- the event survives with its aggregate counts, so the
    -- reports and the risk history stay intact after the sensitive part is gone.
    evidence_days integer not null
        constraint retention_evidence_days_range check (evidence_days between 1 and 3650),

    -- Incidents, and by cascade their notes. Seven years by default because
    -- regulated customers ask for it.
    incident_days integer not null
        constraint retention_incident_days_range check (incident_days between 30 and 3650),

    -- Evidence lives on the event row, so an evidence window longer than the
    -- event window is a promise the schema cannot keep: the row is deleted at
    -- event_days and takes the evidence with it. Rejecting the setting is better
    -- than accepting one that silently means something else.
    constraint retention_evidence_within_event check (evidence_days <= event_days),

    updated_at timestamptz not null default now(),
    -- Null for the defaults; set to the user who changed them. Who shortened
    -- retention, and when, is a question an auditor asks.
    updated_by uuid,

    -- The column list on SET NULL is not decoration. Without it PostgreSQL nulls
    -- every column of the key, tenant_id included, and tenant_id is not null --
    -- so deleting the user would fail rather than orphaning the reference. Every
    -- other composite key in this schema had that defect until 0018; this one
    -- was written after it was found.
    foreign key (tenant_id, updated_by) references users (tenant_id, id)
        on delete set null (updated_by)
);

alter table retention_settings enable row level security;
alter table retention_settings force row level security;

create policy tenant_isolation on retention_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update on retention_settings to dlp_app;
-- The sweep runs across tenants and so reads through the system role.
grant select on retention_settings to dlp_system;

-- No delete, for either role. Deleting the row is not "reset to defaults", it is
-- a way to silently lengthen retention back to whatever the shipped default
-- happens to be that release -- past a ceiling a tenant deliberately set, with
-- nothing in the audit log that reads like a change. Setting the numbers back is
-- an update, and an update is audited.
revoke delete on retention_settings from dlp_app, dlp_system;

-- The evidence sweep's predicate. Partial, because the column is null on the
-- overwhelming majority of rows -- evidence is captured only when a tenant turns
-- it on for a specific policy -- and a full index on events for the sake of a
-- daily job would be paid for on every insert.
create index events_evidence_expiry_idx
    on events (tenant_id, occurred_at)
    where evidence is not null;
