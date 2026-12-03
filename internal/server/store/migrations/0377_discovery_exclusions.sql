-- Directories the data-at-rest scan does not enter. One row per tenant.
-- A directory name skips that name anywhere. A path skips that path and
-- what is under it. The agent reads the list from the next published
-- policy bundle. The scan still does not open network shares, mail stores
-- or databases.

create table discovery_exclusions (
    tenant_id uuid primary key references tenants (id) on delete cascade,
    patterns  text[] not null default '{}'
);

alter table discovery_exclusions enable row level security;
alter table discovery_exclusions force row level security;

create policy tenant_isolation on discovery_exclusions
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on discovery_exclusions to dlp_app, dlp_system;
