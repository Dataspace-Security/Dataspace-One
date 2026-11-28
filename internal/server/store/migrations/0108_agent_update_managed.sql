-- A device whose agent was installed from the deb or rpm is updated by its
-- package manager, not by itself: the unit's ProtectSystem=strict leaves
-- /usr/bin read-only to the agent, and the package owns that file anyway.
-- Such an agent now reports 'managed' for an offer instead of trying the
-- swap and reporting 'failed', which would count against the version in
-- the agent update's health check and halt a rollout that is healthy on
-- every machine that can take it. See internal/agent/selfupdate/managed.go.
alter table devices
    drop constraint devices_agent_update_state_check,
    add constraint devices_agent_update_state_check
        check (agent_update_state in ('downloading', 'restarting', 'confirming',
                                      'updated', 'failed', 'refused', 'managed'));
