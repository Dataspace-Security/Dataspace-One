-- On-premises Active Directory over LDAP, for discovery (computers) and for
-- directory sync (groups), and Entra ID group sync.
--
-- Synced groups are kept apart from SCIM's: a directory's groups hold every
-- employee, and making each a console account would fill the member list and
-- the seat count. A synced group is its name and its members' addresses --
-- what a policy scoped to the group expands into at publish -- and the policy
-- editor offers SCIM and synced groups together.
alter table discovery_sources drop constraint if exists discovery_sources_kind_check;
alter table discovery_sources add constraint discovery_sources_kind_check
    check (kind in ('entra', 'azure', 'aws', 'gcp', 'ldap'));

alter table discovered_assets drop constraint if exists discovered_assets_source_check;
alter table discovered_assets add constraint discovered_assets_source_check
    check (source in ('csv', 'intune', 'jamf', 'entra', 'azure', 'aws', 'gcp', 'network', 'ldap'));

create table directory_sync_groups (
    tenant_id uuid not null references tenants (id) on delete cascade,
    id uuid not null,
    source text not null check (source in ('entra', 'ldap')),
    external_id text not null check (char_length(external_id) between 1 and 300),
    name text not null check (char_length(name) between 1 and 256),
    synced_at timestamptz not null,
    primary key (tenant_id, id),
    unique (tenant_id, source, external_id)
);

create table directory_sync_members (
    tenant_id uuid not null,
    group_id uuid not null,
    email text not null check (char_length(email) between 3 and 320),
    primary key (tenant_id, group_id, email),
    foreign key (tenant_id, group_id) references directory_sync_groups (tenant_id, id) on delete cascade
);

alter table directory_sync_groups enable row level security;
alter table directory_sync_groups force row level security;
create policy tenant_isolation on directory_sync_groups
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

alter table directory_sync_members enable row level security;
alter table directory_sync_members force row level security;
create policy tenant_isolation on directory_sync_members
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on directory_sync_groups, directory_sync_members to dlp_app, dlp_system;
