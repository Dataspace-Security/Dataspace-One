-- 0633: an agent installed from a package (.deb, .rpm, .msi, .pkg) now takes
-- a new version the way it was installed: it downloads the signed release's
-- package, checks its SHA-256 against the signed descriptor, and hands it to
-- the platform's installer (apt/dnf/rpm, msiexec, installer) running outside
-- the agent's own service. While that runs the device reports 'installing';
-- the new version reports as usual once it starts. 'managed' stays allowed
-- for agents released before this, which still report it.
alter table devices
    drop constraint devices_agent_update_state_check,
    add constraint devices_agent_update_state_check
        check (agent_update_state in ('downloading', 'installing', 'restarting', 'confirming',
                                      'updated', 'failed', 'refused', 'managed'));
