-- Minimum supported agent version, per tenant (PRD Part I / Rule 21).
--
-- Below it an agent is told on every heartbeat that it must update (and then
-- takes its ring's update even on a metered connection), and the console
-- shows it with the "unsupported agent" coverage gap. The platform operator
-- sets a floor for every tenant with the server's -min-agent-version flag;
-- this column lets a tenant require a newer build than that, never an older
-- one (internal/agentversion.EffectiveMinimum). Empty means the tenant has not
-- set one. A release version like 1.4.0, checked by the API.
alter table coverage_settings
    add column min_agent_version text not null default ''
        constraint coverage_settings_min_agent_version_check check (char_length(min_agent_version) <= 64);
