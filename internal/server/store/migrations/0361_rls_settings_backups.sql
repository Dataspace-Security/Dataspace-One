-- server_settings (0347) and backup_manifests (0346) were created with a
-- tenant_id and no row policy. Every other tenant table forces isolation.
-- dlp_system keeps BYPASSRLS, so the backup sweeper's cross-tenant reads
-- still run through InSystem. The request path uses dlp_app and now cannot
-- see another tenant's row.

alter table server_settings enable row level security;
alter table server_settings force row level security;

drop policy if exists tenant_isolation on server_settings;
create policy tenant_isolation on server_settings
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on server_settings to dlp_app, dlp_system;

alter table backup_manifests enable row level security;
alter table backup_manifests force row level security;

drop policy if exists tenant_isolation on backup_manifests;
create policy tenant_isolation on backup_manifests
    using (tenant_id = app_current_tenant())
    with check (tenant_id = app_current_tenant());

grant select, insert, update, delete on backup_manifests to dlp_app, dlp_system;
