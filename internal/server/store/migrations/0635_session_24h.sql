-- 0635: console sign-ins last a day.
--
-- The idle timeout may now be set up to 1440 minutes (24 hours), and that is
-- the default for a workspace that has not chosen one. Workspaces still on
-- the old default (30) move to the new one; a workspace that chose its own
-- value keeps it. The absolute session lifetime (store.SessionLifetime)
-- rises from 8 to 24 hours in the same release.
alter table tenant_identity_settings
    drop constraint tenant_identity_settings_idle_chk;
alter table tenant_identity_settings
    add constraint tenant_identity_settings_idle_chk check (idle_timeout_minutes between 5 and 1440);
alter table tenant_identity_settings
    alter column idle_timeout_minutes set default 1440;
-- The migration runs with no tenant bound, so RLS would match no row; lift it
-- for the update alone (0021's pattern) and put it back.
alter table tenant_identity_settings disable row level security;
update tenant_identity_settings set idle_timeout_minutes = 1440 where idle_timeout_minutes = 30;
alter table tenant_identity_settings enable row level security;
