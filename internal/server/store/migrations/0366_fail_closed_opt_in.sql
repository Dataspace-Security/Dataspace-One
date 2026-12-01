-- 0364 first shipped this column defaulting to on, which denied a file, USB,
-- print or paste action after an upgrade with nobody opting in. ADR-0004
-- says fail-closed is never the default. Rows already filled by that
-- default go back to off. An owner turns it on afterwards, on purpose.

alter table server_settings alter column fail_closed_blocking set default false;

-- dlp_migrate is subject to FORCE ROW LEVEL SECURITY and binds no tenant, so
-- an update with the policy on matches nothing and is still recorded as
-- applied. The disable lasts for this transaction only.
alter table server_settings disable row level security;

update server_settings set fail_closed_blocking = false where fail_closed_blocking = true;

alter table server_settings enable row level security;
alter table server_settings force row level security;
