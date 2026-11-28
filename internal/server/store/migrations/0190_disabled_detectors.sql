-- Built-in detectors a tenant has switched off (Data types in the console).
--
-- The built-in identifiers are on by default; a row here is one an
-- administrator turned off, because it matches too often for them (phone
-- numbers alone are the usual one). The next publish carries the list in
-- the signed bundle (policy.Bundle.DisabledDetectors) and the endpoint
-- leaves those detectors out of its set. Each id is also a manifest entry,
-- so the publish lists the switch as a change, and every switch is audited.
--
-- Only rows for switched-off detectors exist: turning one back on deletes
-- its row, and a detector with no row is on.

create table if not exists disabled_detectors (
    tenant_id   uuid not null references tenants (id) on delete cascade,
    detector_id text not null
        constraint disabled_detectors_id_check check (detector_id ~ '^[a-z][a-z0-9_]{1,62}$'),
    disabled_by uuid,
    disabled_at timestamptz not null default now(),

    primary key (tenant_id, detector_id),
    foreign key (tenant_id, disabled_by) references users (tenant_id, id)
        on delete set null (disabled_by)
);

alter table disabled_detectors enable row level security;
alter table disabled_detectors force row level security;

create policy tenant_isolation on disabled_detectors
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on disabled_detectors to dlp_app, dlp_system;
