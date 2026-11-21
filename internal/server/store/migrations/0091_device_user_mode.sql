-- Devices whose agent runs for one user rather than as a system service.
--
-- `dssone-agent install -user` exists for machines where nobody can get
-- administrator rights. The agent is then registered for the signed-in user
-- alone (a Run entry on Windows, a LaunchAgent on macOS, a systemd user unit on
-- Linux): it runs only while they are signed in, sees only the files they can
-- read, and they can stop it. That is real coverage, and less of it than a
-- system service gives, so the console says which a device has rather than
-- showing both as the same green row.
--
-- Reported on every heartbeat, like health_insecure_transport (0027), so a
-- device reinstalled as a service corrects itself on its next beat. False is
-- the honest default for the fleet that exists: every agent before this one
-- could only install as a system service.
alter table devices
    add column health_user_mode boolean not null default false;
